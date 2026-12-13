package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// fakeItems is the broker's side of deletion requests: one item per path, answered with the
// configured decision.
type fakeItems struct {
	kinds     map[string]string // path → kind; absent: not_found
	decision  string            // deleted (default), denied, expired, pending
	note      string            // the owner's reason with a denial
	kindLie   string            // answer with this kind instead of the item's
	posts     []api.ItemDeleteIn
	requests  map[string]*api.ItemDeletion
	polls     int
	cancelled []string
}

func (f *fakeServer) setupItems(mux *http.ServeMux) {
	f.items.requests = map[string]*api.ItemDeletion{}
	mux.HandleFunc("POST /v2/items/deletions", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		var in api.ItemDeleteIn
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			apiErr(w, 400, "bad_request", "invalid JSON body")
			return
		}
		f.items.posts = append(f.items.posts, in)
		kind, ok := f.items.kinds[in.Path]
		if !ok {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		if in.Only == api.ItemDeleteEnvOnly && kind != "env-set" && kind != "secret" {
			apiErr(w, 400, "bad_request", in.Path+" is a "+kind+" item, not an env set: ask with aqmas item delete")
			return
		}
		if f.items.kindLie != "" {
			kind = f.items.kindLie
		}
		id := fmt.Sprintf("01ITEMDEL%017d", len(f.items.posts))
		now := time.Now()
		d := &api.ItemDeletion{ID: id, Ref: RefCode(id), Status: "pending", ApproveURL: "https://aqmas.example/#r=" + id, CreatedAt: now.UnixMilli(), ExpiresAt: now.Add(10 * time.Minute).UnixMilli(),
			Path: in.Path, SetID: strings.Repeat("c", 32), Kind: kind, Title: "Staging", Revision: 3}
		f.items.requests[id] = d
		writeJSON(w, 200, d)
	})
	mux.HandleFunc("GET /v2/items/deletions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		d := f.items.requests[r.PathValue("id")]
		if d == nil {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		f.items.polls++
		if d.Status == "pending" {
			switch f.items.decision {
			case "pending":
			case "", "deleted":
				d.Status, d.Ended, d.PurgeAt = "deleted", &api.ItemEnded{Grants: 1, Standing: 1}, time.Date(2026, 12, 20, 9, 30, 0, 0, time.UTC).UnixMilli()
			case "denied":
				d.Status, d.OwnerNote = "denied", f.items.note
			default:
				d.Status = f.items.decision
			}
		}
		writeJSON(w, 200, d)
	})
	mux.HandleFunc("POST /v2/items/deletions/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		d := f.items.requests[r.PathValue("id")]
		if d == nil {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		if d.Status != "pending" {
			apiErr(w, 409, "conflict", "request no longer pending")
			return
		}
		d.Status = "cancelled"
		f.items.cancelled = append(f.items.cancelled, d.ID)
		writeJSON(w, 200, d)
	})
}

func itemEnv(t *testing.T) (*fakeServer, *testEnv) {
	t.Helper()
	f, e := orgEnv(t)
	f.items.kinds = map[string]string{"acme/web/staging": "env-set", "acme/dev/github-old": "github"}
	return f, e
}

func TestItemDeleteOutcomes(t *testing.T) {
	for decision, want := range map[string]int{"deleted": ExitOK, "denied": ExitDenied, "expired": ExitExpired} {
		f, e := itemEnv(t)
		f.items.decision, f.items.note = decision, "Keep it for now."
		d, err := e.ItemDelete(context.Background(), ItemDeleteOptions{Path: "acme/dev/github-old", Why: "a duplicate of acme/dev/github"})
		if got := ExitCode(err); got != want || d.Status != decision {
			t.Errorf("%s: exit %d (%v), status %s", decision, got, err, d.Status)
		}
		log := e.stderr.String()
		if !strings.Contains(log, "delete the github item acme/dev/github-old") || !strings.Contains(log, "Ref "+RefCode(d.ID)) || !strings.Contains(log, "nothing changes unless the owner approves") || !strings.Contains(log, "Ctrl-C withdraws") {
			t.Errorf("%s: stderr %s", decision, log)
		}
		if len(f.items.posts) != 1 || f.items.posts[0] != (api.ItemDeleteIn{Path: "acme/dev/github-old", Reason: "a duplicate of acme/dev/github"}) {
			t.Errorf("%s: posts %+v", decision, f.items.posts)
		}
		switch decision {
		case "deleted":
			out := e.stdout.String()
			for _, w := range []string{"deleted acme/dev/github-old (github " + strings.Repeat("c", 32) + ", revision 3)", "ended 1 grant(s), 1 don't-ask-again rule(s)", "restore it from the Vault's bin until 2026-12-20 09:30 UTC"} {
				if !strings.Contains(out, w) {
					t.Errorf("stdout lacks %q: %s", w, out)
				}
			}
		case "denied":
			if !strings.Contains(err.Error(), "Keep it for now.") || e.stdout.Len() != 0 {
				t.Errorf("denied: %v, stdout %q", err, e.stdout)
			}
		}
	}
	// --json: the whole answer.
	_, e := itemEnv(t)
	if _, err := e.ItemDelete(context.Background(), ItemDeleteOptions{Path: "acme/web/staging", Why: "the stack is gone", EnvOnly: true, JSON: true}); err != nil {
		t.Fatal(err)
	}
	var j api.ItemDeletion
	if err := json.Unmarshal(e.stdout.Bytes(), &j); err != nil || j.Status != "deleted" || j.Ended == nil || j.Ended.Grants != 1 {
		t.Fatalf("json: %v %s", err, e.stdout)
	}
}

func TestItemDeleteRefusals(t *testing.T) {
	f, e := itemEnv(t)
	ctx := context.Background()
	// Refused before anything is sent.
	for _, o := range []ItemDeleteOptions{{Path: "acme/web", Why: "x"}, {Path: "acme/web/staging"}, {Path: "acme/web/staging", Why: "two\nlines"}} {
		if _, err := e.ItemDelete(ctx, o); ExitCode(err) != ExitUsage {
			t.Errorf("%+v: %v", o, err)
		}
	}
	if len(f.items.posts) != 0 {
		t.Fatalf("sent %+v", f.items.posts)
	}
	// set delete: only=env-set; a GitHub item is refused by the broker.
	if _, err := e.ItemDelete(ctx, ItemDeleteOptions{Path: "acme/dev/github-old", Why: "x", EnvOnly: true}); err == nil || !strings.Contains(err.Error(), "aqmas item delete") {
		t.Fatalf("set delete of a GitHub item: %v", err)
	}
	if f.items.posts[0].Only != api.ItemDeleteEnvOnly {
		t.Fatalf("posted %+v", f.items.posts[0])
	}
	// An unknown path: not found, with a hint.
	if _, err := e.ItemDelete(ctx, ItemDeleteOptions{Path: "acme/web/nope", Why: "x"}); err == nil || !strings.Contains(err.Error(), "aqmas ls") {
		t.Fatalf("unknown path: %v", err)
	}
	// A broker that answers about another kind than set delete allows: withdrawn at once.
	f.items.kindLie = "signer"
	if _, err := e.ItemDelete(ctx, ItemDeleteOptions{Path: "acme/web/staging", Why: "x", EnvOnly: true}); err == nil || !strings.Contains(err.Error(), "differs from what was sent") {
		t.Fatalf("a mismatched answer: %v", err)
	}
	if len(f.items.cancelled) != 1 {
		t.Fatalf("a mismatched request was not withdrawn: %v", f.items.cancelled)
	}
	f.items.kindLie = ""

	// Ctrl-C while waiting withdraws the request.
	f.items.decision = "pending"
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	go func() {
		for cctx.Err() == nil {
			time.Sleep(10 * time.Millisecond)
			f.mu.Lock()
			polled := f.items.polls > 0
			f.mu.Unlock()
			if polled {
				cancel()
			}
		}
	}()
	_, err := e.ItemDelete(cctx, ItemDeleteOptions{Path: "acme/web/staging", Why: "x"})
	if ExitCode(err) != ExitCancelled || len(f.items.cancelled) != 2 {
		t.Fatalf("Ctrl-C: %v, cancelled %v", err, f.items.cancelled)
	}
}

func TestMCPDeleteItem(t *testing.T) {
	f, e := itemEnv(t)
	s := startMCP(t, e.Env)
	s.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "0"}})
	text, isErr := s.tool("aqmas_delete_item", map[string]any{"path": "acme/web/staging", "why": "the stack is gone", "env_set_only": true})
	var out struct {
		Status, Ref, Path, Kind, Result string
		Ended                           *api.ItemEnded
		Restorable                      string `json:"restorable_until"`
	}
	if isErr || json.Unmarshal([]byte(text), &out) != nil || out.Status != "deleted" || out.Path != "acme/web/staging" || out.Kind != "env-set" || len(out.Ref) != 6 || out.Ended == nil || out.Ended.Grants != 1 || out.Restorable != "2026-12-20T09:30:00Z" || !strings.HasPrefix(out.Result, "deleted acme/web/staging") {
		t.Fatalf("delete: %s", text)
	}
	if f.items.posts[0].Only != api.ItemDeleteEnvOnly {
		t.Fatalf("posted %+v", f.items.posts[0])
	}
	f.items.decision = "denied"
	if text, isErr = s.tool("aqmas_delete_item", map[string]any{"path": "acme/dev/github-old", "why": "duplicate"}); !isErr || !strings.Contains(text, "exit code: 3") {
		t.Fatalf("denied: %s", text)
	}
	if text, isErr = s.tool("aqmas_delete_item", map[string]any{"path": "acme/dev/github-old"}); !isErr || !strings.Contains(text, "why") {
		t.Fatalf("without why: %s", text)
	}
}

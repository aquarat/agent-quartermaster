package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// fakeTargets is the broker's side of SSH target proposals.
type fakeTargets struct {
	absent    bool   // a bastion before 0.18.0: its router's plain 404
	decision  string // approved (default), denied, expired, superseded, pending
	posts     []api.TargetProposalBody
	props     map[string]*api.TargetProposal
	polls     int
	cancelled []string
}

func (f *fakeServer) setupTargets(mux *http.ServeMux) {
	f.targets.props = map[string]*api.TargetProposal{}
	mux.HandleFunc("POST /v2/target-proposals", func(w http.ResponseWriter, r *http.Request) {
		host, ok := f.host(w, r)
		if !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.targets.absent {
			http.Error(w, "404 page not found", http.StatusNotFound)
			return
		}
		var in api.TargetProposalBody
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			apiErr(w, 400, "bad_request", "invalid JSON body")
			return
		}
		f.targets.posts = append(f.targets.posts, in)
		id := fmt.Sprintf("01TARGET%018d", len(f.targets.posts))
		now := time.Now()
		t := in.ProposedTarget
		if t.Port == 0 {
			t.Port = 22
		}
		p := &api.TargetProposal{ID: id, Ref: RefCode(id), Host: host, Address: "127.0.0.1", Target: t, Reason: in.Reason, Status: "pending",
			Created: now.UnixMilli(), Expires: now.Add(10 * time.Minute).UnixMilli()}
		f.targets.props[id] = p
		writeJSON(w, 200, p)
	})
	mux.HandleFunc("GET /v2/target-proposals/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		p := f.targets.props[r.PathValue("id")]
		if p == nil {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		f.targets.polls++
		if p.Status == "pending" {
			switch f.targets.decision {
			case "pending":
			case "", "approved":
				p.Status, p.PinnedKey = "approved", p.Target.HostKey
			default:
				p.Status = f.targets.decision
			}
		}
		writeJSON(w, 200, p)
	})
	mux.HandleFunc("POST /v2/target-proposals/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p := f.targets.props[r.PathValue("id")]
		if p == nil || p.Status != "pending" {
			apiErr(w, 409, "conflict", "proposal no longer pending")
			return
		}
		p.Status = "cancelled"
		f.targets.cancelled = append(f.targets.cancelled, p.ID)
		writeJSON(w, 200, p)
	})
}

func testHostKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestHostKeyLine(t *testing.T) {
	_, line := testHostKey(t)
	_, other := testHostKey(t)
	for in, want := range map[string]string{
		line:                        line,
		line + " root@frame\n":      line,
		"192.0.2.98 " + line + "\n": line, // ssh-keyscan
		"# 192.0.2.98:22 SSH-2.0\n192.0.2.98 " + line:                 line,
		"frame," + "192.0.2.98 " + line + "\n" + "192.0.2.98 " + line: line,
	} {
		if got, err := HostKeyLine(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "not a key", line + "\n" + other} {
		if _, err := HostKeyLine(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestTargetPropose(t *testing.T) {
	_, line := testHostKey(t)
	for decision, want := range map[string]int{"approved": ExitOK, "denied": ExitDenied, "expired": ExitExpired, "superseded": ExitExpired} {
		f, e := orgEnv(t)
		f.targets.decision = decision
		keyFile := filepath.Join(t.TempDir(), "frame.key")
		if err := os.WriteFile(keyFile, []byte("192.0.2.98 "+line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := e.TargetPropose(context.Background(), TargetOptions{ProposedTarget: api.ProposedTarget{Name: "frame-2", Address: "192.0.2.98", Users: []string{"root"}}, HostKeyFile: keyFile, Why: "the second frame"})
		if got := ExitCode(err); got != want || r.Status != decision {
			t.Errorf("%s: exit %d (%v), status %s", decision, got, err, r.Status)
		}
		out := e.stderr.String()
		if !strings.Contains(out, "Ref "+RefCode(r.ID)) || !strings.Contains(out, "Ctrl-C withdraws") || !strings.Contains(out, "SHA256:") {
			t.Errorf("%s: stderr %s", decision, out)
		}
		if decision == "approved" && !strings.Contains(out, "aqmas ssh frame-2") {
			t.Errorf("approved: stderr %s", out)
		}
		if len(f.targets.posts) != 1 || f.targets.posts[0].HostKey != line || f.targets.posts[0].Reason != "the second frame" {
			t.Errorf("%s: posts %+v", decision, f.targets.posts)
		}
	}
	// Refused before anything is sent.
	f, e := orgEnv(t)
	for _, o := range []TargetOptions{
		{ProposedTarget: api.ProposedTarget{Name: "Frame", Address: "a", Users: []string{"root"}}, Why: "x"},
		{ProposedTarget: api.ProposedTarget{Name: "frame", Users: []string{"root"}}, Why: "x"},
		{ProposedTarget: api.ProposedTarget{Name: "frame", Address: "a", Users: []string{"root"}}},
		{ProposedTarget: api.ProposedTarget{Name: "frame", Address: "a", Users: []string{"root"}, HostKey: "nope"}, Why: "x"},
		{ProposedTarget: api.ProposedTarget{Name: "frame", Address: "a", Users: []string{"root"}, HostKey: line}, HostKeyFile: "/x", Why: "x"},
	} {
		if _, err := e.TargetPropose(context.Background(), o); ExitCode(err) != ExitUsage {
			t.Errorf("%+v: %v", o, err)
		}
	}
	if len(f.targets.posts) != 0 {
		t.Fatal("a refused proposal was sent")
	}
	// An older bastion.
	f.targets.absent = true
	if _, err := e.TargetPropose(context.Background(), TargetOptions{ProposedTarget: api.ProposedTarget{Name: "frame", Address: "a", Users: []string{"root"}}, Why: "x"}); err == nil || !strings.Contains(err.Error(), "older than 0.18.0") {
		t.Fatalf("older bastion: %v", err)
	}
	// Ctrl-C while waiting withdraws the proposal.
	f, e = orgEnv(t)
	f.targets.decision = "pending"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			time.Sleep(10 * time.Millisecond)
			f.mu.Lock()
			polled := f.targets.polls > 0
			f.mu.Unlock()
			if polled {
				cancel()
			}
		}
	}()
	_, err := e.TargetPropose(ctx, TargetOptions{ProposedTarget: api.ProposedTarget{Name: "frame", Address: "a", Users: []string{"root"}}, Why: "x"})
	f.mu.Lock()
	n := len(f.targets.cancelled)
	f.mu.Unlock()
	if ExitCode(err) != ExitCancelled || n != 1 {
		t.Fatalf("cancel: %v, %d withdrawn", err, n)
	}
}

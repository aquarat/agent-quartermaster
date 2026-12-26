//go:build linux

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/cfaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
)

// The decisions of a batch and a click under a window are announced as a tap's decision is:
// each with what was applied (action, kind, target, host, duration, Ref), and with the batch
// or the window it was made under.
func TestBatchAndWindowNoticesSayWhatWasApplied(t *testing.T) {
	ctx := t.Context()
	e := newEnv(t)
	e.setupOwner()
	cert := e.enrollHost("workload")
	organise(t, e)
	fix := sealBuckets(t, e, &syncBuffer{})
	agent := e.agentClient(&cert)
	s := e.s
	var mu sync.Mutex
	var notices []string
	s.notify.Dispatch = func(title, text, url string) {
		mu.Lock()
		notices = append(notices, title+"|"+text)
		mu.Unlock()
	}
	sent := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := notices
		notices = nil
		return out
	}
	var asked []string
	for range 3 {
		rc, _, status := e.request(agent, "db-1", "alice", 300)
		mustStatus(t, "request", status, 201)
		asked = append(asked, rc.ID)
	}
	slices.Sort(asked) // a batch applies its members in the order of their IDs
	sent()
	sess := ids.Hash(e.sess)
	pk, err := s.store.Q().SessionPasskeyID(ctx, sess)
	requireNoError(t, err)
	req := func(v any) *http.Request {
		b, _ := json.Marshal(v)
		return httptest.NewRequest("POST", "/", bytes.NewReader(b))
	}

	// A batch of two denials: one notice for each member.
	beg, err := s.batchBegin(ctx, req(map[string]any{"items": []ordinaryChoice{{asked[1], "deny", 0}, {asked[0], "deny", 0}}}), sess)
	requireNoError(t, err)
	ch := beg.(api.ChallengeResponse)
	var batch struct{ ID string }
	requireNoError(t, json.Unmarshal([]byte(ch.Canonical), &batch))
	_, err = s.batchFinish(ctx, req(api.DecideRequest{ChallengeID: ch.ChallengeID, Assertion: e.auth.Assert(canon.Challenge(ch.Canonical))}), sess)
	requireNoError(t, err)
	got := sent()
	for i, id := range asked[:2] {
		want := "aqmas: batch|personal/fleet/db-1: aqmas: deny ssh alice@db-1 for workload, ttl 0s, standing 0h [ref " + ref(id) + "] in batch " + ref(batch.ID) + " (" + string(rune('1'+i)) + " of 2)"
		if len(got) != 2 || got[i] != want {
			t.Fatalf("batch notices %q, want member %d to be %q", got, i+1, want)
		}
	}

	// A click under a window: what was applied, and the window.
	profiles, err := s.windowProfiles(ctx, s.store.Q(), sess, pk)
	requireNoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireNoError(t, err)
	public, err := key.PublicKey.Bytes()
	requireNoError(t, err)
	ctx = context.WithValue(ctx, ctxAccessSub, "verified-owner")
	s.access = &cfaccess.Verifier{}
	_, err = s.store.DB().Exec(`UPDATE web_sessions SET access_sub=? WHERE hash=?`, "verified-owner", sess)
	requireNoError(t, err)
	terms, err := s.windowTerms(ctx, s.store.Q(), sess, pk, ids.Secret(32), windowOpen{profiles[0].Org, 300, encodeID(public), encodeID(e.auth.CredID)})
	requireNoError(t, err)
	w, rec, err := s.stageWindow(ctx, s.store.Q(), sess, pk, terms, "test")
	requireNoError(t, err)
	s.seal.windows.publish(w)
	in := windowClick{ID: rec.ID, Token: rec.Token, Choice: ordinaryChoice{asked[2], "deny", 0}}
	prep, err := s.windowPrepare(ctx, req(in), sess)
	requireNoError(t, err)
	prop := prep.(map[string]string)
	in.Proposal = prop["proposal_id"]
	sigHash := sha256.Sum256(windowMessage(fix.inst[:], rec.ID, in.Proposal, canon.Challenge(prop["canonical"])))
	rr, ss, err := ecdsa.Sign(rand.Reader, key, sigHash[:])
	requireNoError(t, err)
	in.Proof = encodeID(append(rr.FillBytes(make([]byte, 32)), ss.FillBytes(make([]byte, 32))...))
	sent()
	_, err = s.windowConfirm(ctx, req(in), sess)
	requireNoError(t, err)
	got = sent()
	start := "aqmas: window decision|personal/fleet/db-1: aqmas: deny ssh alice@db-1 for workload, ttl 0s, standing 0h [ref " + ref(asked[2]) + "] under window opened by passkey "
	if len(got) != 1 || !strings.HasPrefix(got[0], start) || !strings.HasSuffix(got[0], " [window "+rec.ID+"]") {
		t.Fatalf("window notice %q, want it to start %q and name the window", got, start)
	}
}

// The members of a batch that are not request decisions name their item, host and Ref too.
func TestBatchMemberNoticeOfOtherKinds(t *testing.T) {
	const how = "in batch 9F2C11 (1 of 2)"
	env := `{"action":"approve","id":"01HZZZZZZZZZZZZZZZZZABC123","metadata":"{\"host\":\"hosta\",\"mode\":\"run\",\"path\":\"client-a/paas/app\"}","object":"env","ttl_seconds":600,"v":3}`
	if got, want := batchMemberNotice(env, how), "client-a/paas/app: aqmas: approve env release for hosta, ttl 600s [ref ABC123] "+how; got != want {
		t.Errorf("env member: %q, want %q", got, want)
	}
	describe := `{"action":"describe-accept","id":"01HZZZZZZZZZZZZZZZZZABC123","metadata":"{\"host\":\"hosta\",\"path\":\"client-a/paas/app\"}","object":"vault","v":3}`
	if got, want := batchMemberNotice(describe, how), "client-a/paas/app: aqmas: accept hosta's description [ref ABC123] "+how; got != want {
		t.Errorf("describe member: %q, want %q", got, want)
	}
}

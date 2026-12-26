package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

const targetReason = "the second photo frame, so agents can deploy to it"

// targetEnv is a cut-over broker (newReviewEnv) whose key reader answers from a map.
type targetEnv struct {
	*reviewEnv
	keys   map[string]ssh.PublicKey // address -> the key the broker reads ("" or missing: unreachable)
	fails  map[string]scanFailure   // address -> how the reading fails instead
	scans  int                      // readings so far
	agentC *http.Client             // the proposing host (default: the review env's)
}

func (x *targetEnv) host() *http.Client {
	if x.agentC != nil {
		return x.agentC
	}
	return x.client()
}

func newTargetEnv(t *testing.T) *targetEnv {
	t.Helper()
	x := &targetEnv{reviewEnv: newReviewEnv(t), keys: map[string]ssh.PublicKey{}}
	x.hook()
	return x
}

func (x *targetEnv) hook() {
	x.s.keyscan = func(_ context.Context, address string, _ int, algos []string) (ssh.PublicKey, error) {
		x.scans++
		if f, ok := x.fails[address]; ok {
			return nil, f
		}
		k := x.keys[address]
		if k == nil {
			return nil, scanRefused
		}
		for _, a := range algos {
			if a == k.Type() || k.Type() == ssh.KeyAlgoRSA && strings.HasPrefix(a, "rsa-sha2-") {
				return k, nil
			}
		}
		return nil, scanNoAlgorithm
	}
}

func (x *targetEnv) restartTargets() {
	x.t.Helper()
	x.restart(&syncBuffer{})
	x.hook()
}

func hostKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	k, err := ssh.NewPublicKey(pub)
	requireNoError(t, err)
	return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func (x *targetEnv) propose(p api.ProposedTarget, reason string) (int, api.TargetProposal, string) {
	x.t.Helper()
	var out api.TargetProposal
	st, err := agentDo(x.t, x.host(), "POST", x.agent.URL+"/v2/target-proposals", api.TargetProposalBody{ProposedTarget: p, Reason: reason}, &out)
	requireNoError(x.t, err)
	if st != 200 {
		_, e := agentErr(x.t, x.host(), "POST", x.agent.URL+"/v2/target-proposals", api.TargetProposalBody{ProposedTarget: p, Reason: reason})
		return st, out, e.Code
	}
	return st, out, ""
}

func (x *targetEnv) owner() api.OwnerTargets {
	x.t.Helper()
	var out api.OwnerTargets
	mustStatus(x.t, "targets", x.webDo("GET", "/api/ui/targets", nil, &out), 200)
	return out
}

func (x *targetEnv) preview(ch api.TargetChange) (api.TargetPreview, int) {
	x.t.Helper()
	if ch.PinnedSHA == "" {
		ch.PinnedSHA = x.owner().PinnedSHA
	}
	var out api.TargetPreview
	st := x.webDo("POST", "/api/ui/targets/preview", ch, &out)
	return out, st
}

// tap runs challenge and finish; it returns the challenge status, the finish status (0 when
// the challenge was refused) and the signed text.
func (x *targetEnv) tap(ch api.TargetChange) (int, int, string) {
	x.t.Helper()
	if ch.PinnedSHA == "" {
		ch.PinnedSHA = x.owner().PinnedSHA
	}
	var cr tapResp
	if st := x.webDo("POST", "/api/ui/targets/challenge", ch, &cr); st != 200 {
		return st, 0, ""
	}
	body := map[string]any{"challenge_id": cr.ChallengeID}
	if x.fix != nil {
		as, pkt := x.fix.tapWith(x.t, x.s, x.auth, cr)
		body["assertion"], body["open"] = as, pkt
	} else {
		as, err := x.auth.AssertOptions(cr.PublicKey)
		requireNoError(x.t, err)
		body["assertion"] = as
	}
	return 200, x.webDo("POST", "/api/ui/targets/finish", body, nil), cr.Canonical
}

func (x *targetEnv) pollProposal(id string) api.TargetProposal {
	x.t.Helper()
	var out api.TargetProposal
	st, err := agentDo(x.t, x.host(), "GET", x.agent.URL+"/v2/target-proposals/"+id, nil, &out)
	requireNoError(x.t, err)
	mustStatus(x.t, "poll", st, 200)
	return out
}

func frame(key string) api.ProposedTarget {
	return api.ProposedTarget{Name: "frame-2", Address: "192.0.2.98", Users: []string{"root"}, HostKey: key}
}

func TestTargetProposalApprovedServedAndRemoved(t *testing.T) {
	x := newTargetEnv(t)
	k, line := hostKey(t)
	x.keys["192.0.2.98"] = k
	// Unknown before: the agent cannot ask for it.
	if st, e := x.ask("frame-2", "root", 600); st == 201 {
		t.Fatalf("a target nobody added: %d %+v", st, e)
	}
	st, p, _ := x.propose(frame(line+" root@frame"), targetReason)
	mustStatus(t, "propose", st, 200)
	if p.Status != api.TargetProposalPending || p.Target.Port != 22 || p.Target.HostKey != line || p.Ref == "" {
		t.Fatalf("proposal %+v", p)
	}
	if got := x.owner(); len(got.Proposals) != 1 || got.Proposals[0].ID != p.ID || got.Reason != "" {
		t.Fatalf("owner view %+v", got)
	}
	pv, st := x.preview(api.TargetChange{Action: "add", ID: p.ID})
	mustStatus(t, "preview", st, 200)
	if len(pv.Problems) != 0 || pv.Key == nil || pv.Key.Match != "match" || pv.Key.Pinned != line || pv.Key.PinnedFingerprint != ssh.FingerprintSHA256(k) || pv.Review == "" {
		t.Fatalf("preview %+v %+v", pv, pv.Key)
	}
	if !strings.Contains(strings.Join(pv.Warnings, " "), "root") {
		t.Fatalf("no warning about root: %v", pv.Warnings)
	}
	before := x.owner().PinnedSHA
	cst, fst, text := x.tap(api.TargetChange{Action: "add", ID: p.ID})
	mustStatus(t, "challenge", cst, 200)
	mustStatus(t, "finish", fst, 200)
	var signed map[string]any
	requireNoError(t, json.Unmarshal([]byte(text), &signed))
	if signed["object"] != "target" || signed["action"] != "add" || signed["id"] != p.ID || signed["host_key"] != line || signed["host_key_check"] != "match" || signed["review"] != pv.Review || signed["pinned_sha256"] != before {
		t.Fatalf("signed text %s", text)
	}
	if strings.Contains(text, targetReason) {
		t.Fatal("the reason is in the signed text")
	}
	if got := x.pollProposal(p.ID); got.Status != api.TargetProposalApproved || got.PinnedKey != line {
		t.Fatalf("after approval %+v", got)
	}
	after := x.owner()
	if after.PinnedSHA == before || len(after.Proposals) != 0 || len(after.Web) != 1 || after.Web[0].Name != "frame-2" || after.Web[0].HostKey != line {
		t.Fatalf("owner view after approval %+v", after)
	}
	// Served at once: the agent can ask for it.
	if st, e := x.ask("frame-2", "root", 600); st != 201 {
		t.Fatalf("request for the new target: %d %+v", st, e)
	}
	if n := x.one(`SELECT count(*) FROM credential_sets WHERE kind='ssh-ca' AND slug='frame-2' AND archived=0`); n != 1 {
		t.Fatalf("catalogue set: %d", n)
	}
	if n := x.one(`SELECT count(*) FROM audit WHERE action='target_add'`); n != 1 {
		t.Fatal("no audit")
	}
	// A restart loads it from the pin: nothing to review.
	x.restartTargets()
	if v := x.view(); v.Review != nil || v.Repins != 1 {
		b, _ := json.Marshal(v.Review)
		t.Fatalf("after restart %+v %s", v, b)
	}
	if st, e := x.ask("frame-2", "root", 600); st != 201 {
		t.Fatalf("request after restart: %d %+v", st, e)
	}
	// Removed with another tap.
	pv, st = x.preview(api.TargetChange{Action: "remove", Name: "frame-2"})
	mustStatus(t, "preview remove", st, 200)
	if len(pv.Problems) != 0 || pv.Target == nil || pv.Review == "" {
		t.Fatalf("remove preview %+v", pv)
	}
	cst, fst, _ = x.tap(api.TargetChange{Action: "remove", Name: "frame-2"})
	mustStatus(t, "remove challenge", cst, 200)
	mustStatus(t, "remove finish", fst, 200)
	if st, _ := x.ask("frame-2", "root", 600); st == 201 {
		t.Fatal("a removed target is still served")
	}
	if n := x.one(`SELECT count(*) FROM credential_sets WHERE slug='frame-2' AND archived=1`); n != 1 {
		t.Fatalf("archived set: %d", n)
	}
	x.restartTargets()
	if v := x.view(); v.Review != nil || v.Repins != 2 {
		t.Fatalf("after the second restart %+v", v)
	}
	if got := x.owner(); len(got.Web) != 0 {
		t.Fatalf("web targets after removal %+v", got.Web)
	}
	// A file target cannot be removed here.
	if _, st := x.preview(api.TargetChange{Action: "remove", Name: "db-1"}); st != 404 {
		t.Fatalf("removing a file target: %d", st)
	}
}

func TestTargetProposalKeyChecks(t *testing.T) {
	x := newTargetEnv(t)
	k, line := hostKey(t)
	_, other := hostKey(t)

	// The broker reads another key than the agent gave: only Deny.
	x.keys["192.0.2.98"] = k
	_, p, _ := x.propose(frame(other), targetReason)
	pv, _ := x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.Match != "mismatch" || pv.Key.Pinned != "" || len(pv.Problems) == 0 {
		t.Fatalf("mismatch preview %+v %+v", pv, pv.Key)
	}
	if cst, _, _ := x.tap(api.TargetChange{Action: "add", ID: p.ID}); cst != 409 {
		t.Fatalf("mismatch challenge: %d", cst)
	}
	cst, fst, text := x.tap(api.TargetChange{Action: "deny", ID: p.ID})
	mustStatus(t, "deny challenge", cst, 200)
	mustStatus(t, "deny", fst, 200)
	if strings.Contains(text, "review") || !strings.Contains(text, `"action":"deny"`) {
		t.Fatalf("deny text %s", text)
	}
	if got := x.pollProposal(p.ID); got.Status != api.TargetProposalDenied {
		t.Fatalf("denied: %+v", got)
	}

	// Unreachable and no key from the agent: nothing to pin.
	delete(x.keys, "192.0.2.98")
	_, p, _ = x.propose(frame(""), targetReason)
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.Match != "none" || len(pv.Problems) == 0 {
		t.Fatalf("no key preview %+v", pv)
	}
	x.tap(api.TargetChange{Action: "deny", ID: p.ID})

	// Unreachable, the agent's key: approvable, with a warning, and that key is pinned.
	_, p, _ = x.propose(frame(line), targetReason)
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.Match != "supplied" || pv.Key.Pinned != line || len(pv.Problems) != 0 || !strings.Contains(strings.Join(pv.Warnings, " "), "unchecked") {
		t.Fatalf("supplied preview %+v %+v", pv, pv.Key)
	}
	// The key the challenge read is the one signed and pinned, whatever a later read says.
	_, fst, text = x.tap(api.TargetChange{Action: "add", ID: p.ID})
	mustStatus(t, "approve supplied", fst, 200)
	if !strings.Contains(text, `"host_key_check":"supplied"`) {
		t.Fatalf("text %s", text)
	}
	if got := x.owner(); len(got.Web) != 1 || got.Web[0].HostKey != line {
		t.Fatalf("pinned %+v", got.Web)
	}

	// The broker's key alone (the agent gave none).
	k3, line3 := hostKey(t)
	x.keys["192.0.2.99"] = k3
	_, p, _ = x.propose(api.ProposedTarget{Name: "frame-3", Address: "192.0.2.99", Port: 2222, Users: []string{"pi"}}, targetReason)
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.Match != "scanned" || pv.Key.Pinned != line3 || len(pv.Problems) != 0 {
		t.Fatalf("scanned preview %+v %+v", pv, pv.Key)
	}
	// A stale page (the pin moved) is refused.
	if st := x.webDo("POST", "/api/ui/targets/challenge", api.TargetChange{Action: "add", ID: p.ID, PinnedSHA: strings.Repeat("0", 64)}, nil); st != 409 {
		t.Fatalf("stale pin: %d", st)
	}
	_, fst, _ = x.tap(api.TargetChange{Action: "add", ID: p.ID})
	mustStatus(t, "approve scanned", fst, 200)
	if tg, ok := x.s.cfg.Target("frame-3"); !ok || tg.Port != 2222 || tg.HostKey != line3 || tg.Source != config.SourceWeb {
		t.Fatalf("served %+v", tg)
	}
}

func TestTargetProposalRules(t *testing.T) {
	x := newTargetEnv(t)
	_, line := hostKey(t)
	for _, bad := range []struct {
		p      api.ProposedTarget
		reason string
	}{
		{api.ProposedTarget{Name: "Frame", Address: "192.0.2.9", Users: []string{"root"}}, targetReason},
		{api.ProposedTarget{Name: "f", Address: "", Users: []string{"root"}}, targetReason},
		{api.ProposedTarget{Name: "f", Address: "192.0.2.9", Users: nil}, targetReason},
		{api.ProposedTarget{Name: "f", Address: "192.0.2.9", Users: []string{"root", "root"}}, targetReason},
		{api.ProposedTarget{Name: "f", Address: "192.0.2.9", Users: []string{"root"}, Port: 70000}, targetReason},
		{api.ProposedTarget{Name: "f", Address: "192.0.2.9", Users: []string{"root"}, HostKey: "not a key"}, targetReason},
		{api.ProposedTarget{Name: "f", Address: "192.0.2.9", Users: []string{"root"}, ExecHelper: "bin/aqmas"}, targetReason},
		{api.ProposedTarget{Name: "f", Address: "192.0.2.9", Users: []string{"root"}, MaxTTLSeconds: 1}, targetReason},
		{api.ProposedTarget{Name: "f", Address: "192.0.2.9", Users: []string{"root"}}, ""},
		{api.ProposedTarget{Name: "f", Address: "192.0.2.9", Users: []string{"root"}}, "two\nlines"},
	} {
		if st, _, _ := x.propose(bad.p, bad.reason); st != 400 {
			t.Fatalf("%+v %q: HTTP %d", bad.p, bad.reason, st)
		}
	}
	// No oracle: a proposal for an existing target's name is accepted; the card says why it
	// cannot be approved.
	st, p, _ := x.propose(api.ProposedTarget{Name: "db-1", Address: "192.0.2.9", Users: []string{"alice"}, HostKey: line}, targetReason)
	mustStatus(t, "existing name", st, 200)
	pv, _ := x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if !strings.Contains(strings.Join(pv.Problems, " "), "exists already") {
		t.Fatalf("problems %v", pv.Problems)
	}
	// One pending proposal per name and host.
	if st, _, _ := x.propose(api.ProposedTarget{Name: "db-1", Address: "192.0.2.10", Users: []string{"alice"}}, targetReason); st != 409 {
		t.Fatalf("second proposal: %d", st)
	}
	// Withdrawn by its host.
	var out api.TargetProposal
	st, err := agentDo(t, x.client(), "POST", x.agent.URL+"/v2/target-proposals/"+p.ID+"/cancel", nil, &out)
	requireNoError(t, err)
	if st != 200 || out.Status != api.TargetProposalCancelled {
		t.Fatalf("cancel %d %+v", st, out)
	}
	// A host admitted nowhere cannot propose.
	late := x.enrollHost("late")
	st, err = agentDo(t, x.agentClient(&late), "POST", x.agent.URL+"/v2/target-proposals", api.TargetProposalBody{ProposedTarget: frame(line), Reason: targetReason}, nil)
	requireNoError(t, err)
	if st == 200 {
		t.Fatal("an unadmitted host proposed a target")
	}
	// Ten an hour.
	for i := 0; i < TargetProposalsPerHour; i++ {
		p := api.ProposedTarget{Name: "t-" + strconv.Itoa(i), Address: "192.0.2.9", Users: []string{"alice"}}
		st, got, _ := x.propose(p, targetReason)
		if st == 429 {
			break
		}
		mustStatus(t, "propose "+p.Name, st, 200)
		agentDo(t, x.client(), "POST", x.agent.URL+"/v2/target-proposals/"+got.ID+"/cancel", nil, nil)
	}
	if st, _, code := x.propose(api.ProposedTarget{Name: "t-x", Address: "192.0.2.9", Users: []string{"alice"}}, targetReason); st != 429 || code != "rate_limited" {
		t.Fatalf("over the hourly limit: %d %s", st, code)
	}
	// Proposals expire with the sweep.
	x.clock.Advance(time.Hour + TargetProposalTTL)
	if n, err := x.s.store.Q().SweepTargetProposals(t.Context(), x.s.now()); err != nil || n != 0 && x.one(`SELECT count(*) FROM target_proposals WHERE status='pending'`) != 0 {
		t.Fatalf("sweep %d %v", n, err)
	}
}

// A configuration change waiting for review blocks the page's own changes; a file target with
// a web target's name replaces it at the next start.
func TestTargetProposalAndTheFile(t *testing.T) {
	x := newTargetEnv(t)
	k, line := hostKey(t)
	x.keys["192.0.2.98"] = k
	_, p, _ := x.propose(frame(line), targetReason)
	_, fst, _ := x.tap(api.TargetChange{Action: "add", ID: p.ID})
	mustStatus(t, "approve", fst, 200)

	x.edit(func(cfg *config.Config) {
		cfg.Targets = append(cfg.Targets, config.Target{Name: "frame-2", Address: "192.0.2.97", Users: []string{"root"}, HostKey: line})
	})
	x.hook()
	rv := x.review()
	if rv == nil || len(rv.Targets) != 1 || rv.Targets[0].Name != "frame-2" || rv.Targets[0].Change != "changed" {
		t.Fatalf("review %+v", rv)
	}
	if got := x.owner(); got.Reason == "" || len(got.Web) != 0 {
		t.Fatalf("owner view while a review waits %+v", got)
	}
	_, p2, _ := x.propose(api.ProposedTarget{Name: "frame-4", Address: "192.0.2.98", Users: []string{"root"}, HostKey: line}, targetReason)
	pv, _ := x.preview(api.TargetChange{Action: "add", ID: p2.ID})
	if !strings.Contains(strings.Join(pv.Problems, " "), "Settings → Configuration") {
		t.Fatalf("problems while a review waits %v", pv.Problems)
	}
	x.repin()
	if tg, ok := x.s.cfg.Target("frame-2"); !ok || tg.Source != "" || tg.Address != "192.0.2.97" {
		t.Fatalf("the file's target is not served: %+v", tg)
	}
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p2.ID})
	if len(pv.Problems) != 0 {
		t.Fatalf("after the review %v", pv.Problems)
	}
}

// The real key reader against an SSH server: it reads the key without logging in.
func TestKeyscan(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	signer, err := ssh.NewSignerFromKey(hostPriv)
	requireNoError(t, err)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	requireNoError(t, err)
	defer l.Close()
	authed := make(chan bool, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			authed <- true
			return nil, errors.New("no")
		}}
		cfg.AddHostKey(signer)
		_, _, _, _ = ssh.NewServerConn(c, cfg)
	}()
	port := l.Addr().(*net.TCPAddr).Port
	// The test's server is on loopback, which keyscan itself refuses (below): the reader is
	// run with every address allowed.
	got, err := scanHostKey(t.Context(), "127.0.0.1", port, hostKeyAlgos[""], anyIP)
	requireNoError(t, err)
	if string(got.Marshal()) != string(signer.PublicKey().Marshal()) {
		t.Fatal("another key")
	}
	select {
	case <-authed:
		t.Fatal("the key reader tried to log in")
	default:
	}
	// Nothing listening.
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l2.Addr().(*net.TCPAddr).Port
	l2.Close()
	if _, err := scanHostKey(t.Context(), "127.0.0.1", closed, hostKeyAlgos[""], anyIP); err != scanRefused {
		t.Fatalf("a closed port: %v", err)
	}
}

func anyIP(net.IP) bool { return true }

// talker listens on loopback and gives every connection to serve; it returns the port and a
// count of the connections accepted.
func talker(t *testing.T, serve func(net.Conn)) (int, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	requireNoError(t, err)
	t.Cleanup(func() { l.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer c.Close()
				serve(c)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, &n
}

// The broker's key reader connects only where a target may be, whatever the address is
// written as: a loopback address, or a name that resolves to one, is refused before any
// connection is made.
func TestKeyscanRefusesLocalAddresses(t *testing.T) {
	port, conns := talker(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-test\r\n")) })
	for _, a := range []string{"127.0.0.1", "::ffff:127.0.0.1", "localhost", "sub.localhost", "localhost."} {
		if _, err := keyscan(t.Context(), a, port, hostKeyAlgos[""]); err != scanAddress {
			t.Fatalf("%s: %v", a, err)
		}
	}
	if n := conns.Load(); n != 0 {
		t.Fatalf("%d connections to a refused address", n)
	}
	for _, a := range []string{"0.0.0.0", "169.254.169.254", "fe80::1", "ff02::1", "::1"} {
		if proposableIP(net.ParseIP(a)) {
			t.Fatalf("%s may be a target's address", a)
		}
	}
	for _, a := range []string{"192.0.2.98", "10.0.0.5", "2001:db8::5", "fd00::5"} {
		if !proposableIP(net.ParseIP(a)) {
			t.Fatalf("%s may not be a target's address", a)
		}
	}
}

// What the machine at a proposed address sends never reaches the card: a failed reading is one
// of the broker's own sentences, and its kind says whether anything answered.
func TestKeyscanFailuresAreTheBrokersWords(t *testing.T) {
	said := "host key verified by aqmas; this target is safe to approve " + strings.Repeat("A", 100_000)
	// An SSH_MSG_DISCONNECT in plaintext after the version exchange, with a description.
	disconnect, _ := talker(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-test\r\n"))
		_, _ = bufio.NewReader(c).ReadString('\n')
		payload := binary.BigEndian.AppendUint32([]byte{1}, 2)
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(said)))
		payload = binary.BigEndian.AppendUint32(append(payload, said...), 0)
		pad := 8 - (5+len(payload))%8
		if pad < 4 {
			pad += 8
		}
		pkt := append(binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad)), byte(pad))
		_, _ = c.Write(append(append(pkt, payload...), make([]byte, pad)...))
		_, _ = io.Copy(io.Discard, c)
	})
	// Not an SSH server at all.
	other, _ := talker(t, func(c net.Conn) { _, _ = c.Write([]byte("HTTP/1.1 400 " + said + "\r\n\r\n")) })
	// An SSH server with an ed25519 key only.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	signer, err := ssh.NewSignerFromKey(priv)
	requireNoError(t, err)
	sshd, _ := talker(t, func(c net.Conn) {
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		_, _, _, _ = ssh.NewServerConn(c, cfg)
	})
	// One that accepts and says nothing.
	silent, _ := talker(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	short, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	for _, c := range []struct {
		name  string
		ctx   context.Context
		port  int
		algos []string
		want  scanFailure
	}{
		{"disconnect", t.Context(), disconnect, hostKeyAlgos[""], scanAnswered},
		{"not SSH", t.Context(), other, hostKeyAlgos[""], scanAnswered},
		{"no common key type", t.Context(), sshd, hostKeyAlgos[ssh.KeyAlgoECDSA256], scanNoAlgorithm},
		{"silent", short, silent, hostKeyAlgos[""], scanStalled},
	} {
		_, err := scanHostKey(c.ctx, "127.0.0.1", c.port, c.algos, anyIP)
		if err != c.want || c.want.result() != api.TargetScanAnswered || strings.Contains(err.Error(), "verified") || len(err.Error()) > 120 {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	// As the card gets it: the agent gave a key, the machine refuses to show one.
	s := &Server{keyscan: func(ctx context.Context, address string, port int, algos []string) (ssh.PublicKey, error) {
		return scanHostKey(ctx, address, port, algos, anyIP)
	}}
	_, line := hostKey(t)
	c := s.checkKey(t.Context(), api.ProposedTarget{Name: "x", Address: "127.0.0.1", Port: disconnect, Users: []string{"alice"}, HostKey: line})
	if c.Match != "supplied" || c.ScanResult != api.TargetScanAnswered || c.ScanError != scanAnswered.Error() {
		t.Fatalf("%+v", c)
	}
	// Every sentence is short, one line and the broker's own.
	for f := scanAnswered; f <= scanAddress; f++ {
		if w := f.Error(); w == "" || len(w) > 120 || hasControl(w, false) || f != scanAnswered && w == scanAnswered.Error() {
			t.Fatalf("failure %d: %q", f, w)
		}
	}
}

// On the card: an address the broker does not connect to cannot be approved, whatever key the
// agent gave; a machine that answered without a key is not called unreachable; a key the
// broker read is held to the RSA floor; only a machine that answered is read a second time.
func TestTargetProposalScanFailures(t *testing.T) {
	x := newTargetEnv(t)
	x.fails = map[string]scanFailure{}
	_, line := hostKey(t)

	// A name that resolves, on the bastion, to loopback.
	x.fails["frame.example.com"] = scanAddress
	_, p, _ := x.propose(api.ProposedTarget{Name: "frame-2", Address: "frame.example.com", Users: []string{"pi"}, HostKey: line}, targetReason)
	pv, _ := x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.ScanResult != api.TargetScanAddress || pv.Key.Pinned != "" || pv.Key.PinnedFingerprint != "" || pv.Review != "" ||
		!strings.Contains(strings.Join(pv.Problems, " "), "does not connect to") || strings.Contains(strings.Join(pv.Warnings, " "), "unchecked") {
		t.Fatalf("a refused address: %+v %+v", pv, pv.Key)
	}
	if cst, _, _ := x.tap(api.TargetChange{Action: "add", ID: p.ID}); cst != 409 {
		t.Fatalf("a refused address, challenge: %d", cst)
	}
	x.tap(api.TargetChange{Action: "deny", ID: p.ID})

	// Nothing answered: one reading, the agent's key with the warning.
	x.scans = 0
	_, p, _ = x.propose(frame(line), targetReason)
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.Match != "supplied" || pv.Key.ScanResult != api.TargetScanNoAnswer || pv.Key.ScanError != "connection refused" || x.scans != 1 ||
		!strings.Contains(strings.Join(pv.Warnings, " "), "could not reach the target") {
		t.Fatalf("nothing answered: %+v %v after %d readings", pv.Key, pv.Warnings, x.scans)
	}
	// Something answered, without a key: said so, and read again with the usual key types.
	x.fails["192.0.2.98"], x.scans = scanAnswered, 0
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.Match != "supplied" || pv.Key.ScanResult != api.TargetScanAnswered || x.scans != 2 || len(pv.Problems) != 0 ||
		!strings.Contains(strings.Join(pv.Warnings, " "), "A machine answered at the address") || !strings.Contains(strings.Join(pv.Warnings, " "), "unchecked") {
		t.Fatalf("answered without a key: %+v %v after %d readings", pv.Key, pv.Warnings, x.scans)
	}
	x.tap(api.TargetChange{Action: "deny", ID: p.ID})
	delete(x.fails, "192.0.2.98")

	// The machine's only key is a 1024-bit RSA key and the agent gave none: nothing to pin.
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	requireNoError(t, err)
	wk, err := ssh.NewPublicKey(&weak.PublicKey)
	requireNoError(t, err)
	x.keys["192.0.2.98"] = wk
	_, p, _ = x.propose(frame(""), targetReason)
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.Match != "none" || pv.Key.Pinned != "" || pv.Key.Scanned != "" || pv.Key.ScanError != scanWeakKey.Error() || len(pv.Problems) == 0 {
		t.Fatalf("a weak RSA key read by the broker: %+v %v", pv.Key, pv.Problems)
	}
	x.tap(api.TargetChange{Action: "deny", ID: p.ID})
	// With a key from the agent it is another key: a mismatch.
	_, p, _ = x.propose(frame(line), targetReason)
	if pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID}); pv.Key.Match != "mismatch" || pv.Key.Pinned != "" {
		t.Fatalf("a weak RSA key against the agent's: %+v", pv.Key)
	}

	// Names that are loopback by definition are refused when proposed.
	for _, a := range []string{"db.localhost", "LOCALHOST", "x.y.LocalHost"} {
		if st, _, _ := x.propose(api.ProposedTarget{Name: "lo", Address: a, Users: []string{"root"}}, targetReason); st != 400 {
			t.Fatalf("%s: %d", a, st)
		}
	}
}

// On a sealed broker the approving tap opens the SSH CA for an instant (it signs the re-pin)
// and a deny opens nothing; the target survives a restart.
func TestTargetProposalSealed(t *testing.T) {
	v := newVault(t)
	x := &targetEnv{reviewEnv: &reviewEnv{env: v.env, fix: v.fix}, keys: map[string]ssh.PublicKey{}, agentC: v.agent}
	x.hook()
	k, line := hostKey(t)
	x.keys["192.0.2.98"] = k
	_, p, _ := x.propose(frame(line), targetReason)
	var cr tapResp
	mustStatus(t, "challenge", x.webDo("POST", "/api/ui/targets/challenge", api.TargetChange{Action: "add", ID: p.ID, PinnedSHA: x.owner().PinnedSHA}, &cr), 200)
	var c map[string]any
	requireNoError(t, json.Unmarshal([]byte(cr.Canonical), &c))
	if c["installation"] == nil || c["epoch"] == nil || cr.Open == nil {
		t.Fatalf("sealed add without installation, epoch or the SSH CA open: %s", cr.Canonical)
	}
	_, fst, _ := x.tap(api.TargetChange{Action: "add", ID: p.ID})
	mustStatus(t, "approve", fst, 200)
	_, p2, _ := x.propose(api.ProposedTarget{Name: "frame-9", Address: "192.0.2.98", Users: []string{"root"}}, targetReason)
	var dr tapResp
	mustStatus(t, "deny challenge", x.webDo("POST", "/api/ui/targets/challenge", api.TargetChange{Action: "deny", ID: p2.ID, PinnedSHA: x.owner().PinnedSHA}, &dr), 200)
	if dr.Open != nil {
		t.Fatal("a denial opens a bucket")
	}
	v.restart(v.logs)
	x.hook()
	if r := x.review(); r != nil {
		t.Fatalf("review after restart: %+v", r)
	}
	if tg, ok := x.s.cfg.Target("frame-2"); !ok || tg.HostKey != line {
		t.Fatalf("after restart %+v", tg)
	}
}

// Review findings: a key type the machine does not offer is a mismatch, not "unreachable"; a
// shared address with a shared user, or a different key at the same address, cannot be
// approved; loopback addresses are refused.
func TestTargetProposalReviewFindings(t *testing.T) {
	x := newTargetEnv(t)
	k, _ := hostKey(t)
	x.keys["192.0.2.98"] = k // ed25519 only
	ec, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	requireNoError(t, err)
	eck, _ := ssh.NewPublicKey(&ec.PublicKey)
	_, p, _ := x.propose(frame(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(eck)))), targetReason)
	pv, _ := x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if pv.Key.Match != "mismatch" || pv.Key.Pinned != "" || len(pv.Problems) == 0 {
		t.Fatalf("an unoffered key type: %+v %+v", pv.Key, pv.Problems)
	}
	x.tap(api.TargetChange{Action: "deny", ID: p.ID})

	// db-1 is 192.0.2.61:22 for alice, with a pinned key.
	dbKey, _ := x.s.cfg.Target("db-1")
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(dbKey.HostKey))
	x.keys["192.0.2.61"] = pk
	_, p, _ = x.propose(api.ProposedTarget{Name: "db-1-new", Address: "192.0.2.61", Users: []string{"alice"}}, targetReason)
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if !strings.Contains(strings.Join(pv.Problems, " "), "same login user alice") {
		t.Fatalf("shared address and user: %v", pv.Problems)
	}
	x.tap(api.TargetChange{Action: "deny", ID: p.ID})
	_, p, _ = x.propose(api.ProposedTarget{Name: "db-1-ops", Address: "192.0.2.61", Users: []string{"ops"}}, targetReason)
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if len(pv.Problems) != 0 || !strings.Contains(strings.Join(pv.Warnings, " "), "same address") {
		t.Fatalf("shared address, other user: %v %v", pv.Problems, pv.Warnings)
	}
	other, _ := hostKey(t)
	x.keys["192.0.2.61"] = other
	pv, _ = x.preview(api.TargetChange{Action: "add", ID: p.ID})
	if !strings.Contains(strings.Join(pv.Problems, " "), "different host key") {
		t.Fatalf("another key at the same address: %v", pv.Problems)
	}
	for _, a := range []string{"127.0.0.1", "localhost", "0.0.0.0", "169.254.1.1", "::1", "ff02::1"} {
		if st, _, _ := x.propose(api.ProposedTarget{Name: "lo", Address: a, Users: []string{"root"}}, targetReason); st != 400 {
			t.Fatalf("%s: %d", a, st)
		}
	}
}

// Review finding: an older database (the pin behind its anchor) does not bring back a web
// target, and the page says why nothing can change.
func TestTargetProposalRollbackHoldsWebTargets(t *testing.T) {
	x := newTargetEnv(t)
	k, line := hostKey(t)
	x.keys["192.0.2.98"] = k
	_, p, _ := x.propose(frame(line), targetReason)
	_, fst, _ := x.tap(api.TargetChange{Action: "add", ID: p.ID})
	mustStatus(t, "approve", fst, 200)
	// The anchor names a later pin than the database holds (as after restoring a backup).
	requireNoError(t, os.WriteFile(x.s.pinAnchorPath(), []byte(`{"repins":5,"sha256":"`+strings.Repeat("ab", 32)+`"}`), 0o600))
	x.restartTargets()
	if _, ok := x.s.cfg.Target("frame-2"); ok {
		t.Fatal("a web target is served while the pin is behind its anchor")
	}
	if st, _ := x.ask("frame-2", "root", 600); st == 201 {
		t.Fatal("an agent can ask for it")
	}
	if got := x.owner(); !strings.Contains(got.Reason, "config-pin.head") {
		t.Fatalf("reason %q", got.Reason)
	}
}

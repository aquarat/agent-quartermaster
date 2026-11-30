package vet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

func histItem(object, scope string, vetters ...string) string {
	m := map[string]any{"kind": "ssh", "object": object, "ttl_seconds": 60, "outcome": "approved", "decided_by": "owner-tap", "age_seconds": 10}
	if scope != "" {
		m["scope"] = scope
	}
	if vetters != nil {
		m["vetters"] = vetters
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// TestHistoryFiltering: a vetter sees only the history items whose scope allowed it when the
// input was built and still does now; scope and vetters never reach a vetter.
func TestHistoryFiltering(t *testing.T) {
	h := start(t, setup{})
	off := shadowScope("org-b")
	off.Mode = vetapi.ModeOff
	h.push(true, nil, shadowScope("org-a"), off, shadowScope("org-c", "local"))
	all := []string{"anthropic", "openai", "local"}
	history := "[" + strings.Join([]string{
		histItem("h1", "org-a", "anthropic", "local"),
		histItem("h2", "org-b", all...), // scope now off
		histItem("h3", ""),              // an older input: no scope, no vetters
		histItem("h4", "org-c", all...), // org-c now allows only local
		histItem("h5", "org-a", "openai"),
		histItem("h6", "org-z", all...), // a scope not pushed
	}, ",") + "]"
	h.postInput(mkInput(inputSpec{object: "x", history: history}))
	h.waitCalls(3)
	want := map[string][]string{"anthropic": {"h1"}, "openai": {"h5"}, "local": {"h1", "h4"}}
	for v, w := range want {
		reqs := h.fakes[v].requests()
		if len(reqs) != 1 {
			t.Fatalf("%s: %d requests", v, len(reqs))
		}
		user := reqs[0].user
		var in struct {
			Context struct {
				History []map[string]any `json:"history"`
			} `json:"context"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(user, "<request>"), "</request>")), &in); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, it := range in.Context.History {
			got = append(got, it["object"].(string))
			if _, ok := it["scope"]; ok {
				t.Errorf("%s: scope sent", v)
			}
			if _, ok := it["vetters"]; ok {
				t.Errorf("%s: vetters sent", v)
			}
		}
		if !slices.Equal(got, w) {
			t.Errorf("%s sees %v, want %v", v, got, w)
		}
		if strings.Contains(user, "org-b") || strings.Contains(user, "org-c") || strings.Contains(user, `"vetters"`) {
			t.Errorf("%s: %s", v, user)
		}
	}
	// The stored input is untouched.
	var stored string
	_ = h.svc.db.QueryRow(`SELECT input_json FROM inputs`).Scan(&stored)
	if !strings.Contains(stored, `"vetters"`) || !strings.Contains(stored, "h2") {
		t.Error("stored input was changed")
	}
	// A replay under narrower settings: org-a no longer allows anthropic in history either.
	h.push(true, nil, shadowScope("org-a", "openai", "local"), off, shadowScope("org-c", "local"))
	run, err := h.client.StartRun(context.Background(), vetapi.ReplayRequest{Filter: vetapi.Filter{InputIDs: []string{"exec:created:x"}}, Vetter: "local"})
	if err != nil {
		t.Fatal(err)
	}
	h.waitRun(run)
	reqs := h.fakes["local"].requests()
	if len(reqs) != 2 || !strings.Contains(reqs[1].user, `"h1"`) || !strings.Contains(reqs[1].user, `"h4"`) {
		t.Errorf("replay history: %d %s", len(reqs), reqs[len(reqs)-1].user)
	}
}

// TestNarrowedSettings: an input built under wider settings is not sent once its scope
// withholds more, whether the call was queued before the push or is a replay.
func TestNarrowedSettings(t *testing.T) {
	h := start(t, setup{vetters: []string{"anthropic"}, concurrency: 1})
	h.push(true, nil, shadowScope("org-a"))
	f := h.fakes["anthropic"]
	gate := make(chan struct{})
	f.set(func(f *fake) { f.gate = gate })
	h.postInput(mkInput(inputSpec{object: "wide", claims: true}))
	for len(f.requests()) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	narrow := shadowScope("org-a")
	narrow.Withheld = []string{vetapi.GroupPaths}
	h.push(true, nil, narrow)
	f.set(func(f *fake) { f.gate = nil })
	close(gate)
	h.waitCalls(2)
	if r := h.rows("outcome = 'skipped'"); len(r) != 1 || r[0].skip != "disabled" {
		t.Fatalf("queued call under narrowed settings: %+v", r)
	}
	// An input that withholds paths is fine.
	h.postInput(mkInput(inputSpec{object: "narrow", withheld: `["paths"]`}))
	h.waitCalls(3)
	replay := func(id string) []row {
		run, err := h.client.StartRun(context.Background(), vetapi.ReplayRequest{Filter: vetapi.Filter{InputIDs: []string{id}},
			Vetter: "anthropic", Prompts: []string{vetapi.PromptAction}})
		if err != nil {
			t.Fatal(err)
		}
		h.waitRun(run)
		return h.rows("run_id = ?", run)
	}
	before := len(f.requests())
	if r := replay("exec:created:wide"); len(r) != 1 || r[0].skip != "disabled" || len(f.requests()) != before {
		t.Fatalf("replay of a wider input: %+v", r)
	}
	if r := replay("exec:created:narrow"); len(r) != 1 || r[0].outcome != "ok" {
		t.Fatalf("replay of a narrow input: %+v", r)
	}
}

// TestReplayDoesNotStarveLive: a live call queued behind a large replay runs next.
func TestReplayDoesNotStarveLive(t *testing.T) {
	h := start(t, setup{vetters: []string{"anthropic"}, concurrency: 1})
	h.push(true, nil, shadowScope("org-a"))
	f := h.fakes["anthropic"]
	h.postInput(mkInput(inputSpec{object: "old"}))
	h.waitCalls(1)
	gate := make(chan struct{})
	f.set(func(f *fake) { f.gate = gate })
	run, err := h.client.StartRun(context.Background(), vetapi.ReplayRequest{Filter: vetapi.Filter{InputIDs: []string{"exec:created:old"}},
		Vetter: "anthropic", Repeat: 5})
	if err != nil {
		t.Fatal(err)
	}
	for len(f.requests()) < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	h.postInput(mkInput(inputSpec{object: "live"}))
	for len(h.svc.queues["anthropic"]) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if len(h.svc.replayQ["anthropic"]) != 4 {
		t.Fatalf("replay queue %d", len(h.svc.replayQ["anthropic"]))
	}
	f.set(func(f *fake) { f.gate = nil })
	close(gate)
	h.waitRun(run)
	h.waitCalls(7)
	reqs := f.requests()
	if objectOf(reqs[2].user) != "live" {
		var order []string
		for _, r := range reqs {
			order = append(order, objectOf(r.user))
		}
		t.Fatalf("live call waited for the replay: %v", order)
	}
}

func TestPeerListener(t *testing.T) {
	dir, err := os.MkdirTemp("", "vetp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		name    string
		allowed map[int]bool
		ok      bool
	}{{"refused", map[int]bool{os.Getuid() + 1: true}, false}, {"own uid", map[int]bool{os.Getuid(): true}, true}} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".sock")
			ln, err := net.Listen("unix", p)
			if err != nil {
				t.Fatal(err)
			}
			pl := &peerListener{Listener: ln, allowed: tc.allowed, log: discard}
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hi") })}
			go srv.Serve(pl)
			defer srv.Close()
			hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", p)
			}}}
			resp, err := hc.Get("http://vet/")
			if tc.ok != (err == nil) {
				t.Fatalf("ok=%v err=%v", tc.ok, err)
			}
			if err == nil {
				resp.Body.Close()
			}
		})
	}
}

func TestRetryOnlyBeforeSending(t *testing.T) {
	v, err := newVetter(vetterSettings{name: vetapi.VetterAnthropic, timeout: 2 * time.Second}, "k", "")
	if err != nil {
		t.Fatal(err)
	}
	// Nothing listens: the request never left.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	x := v.do(context.Background(), http.MethodPost, "http://"+addr+"/v1/messages", []byte("{}"))
	if x.err == nil || x.connected || !retryable(x) {
		t.Fatalf("refused connection: %+v", x)
	}
	// The connection carried the request, then broke: never retried.
	l, _ = net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		_, _ = c.Read(buf)
		c.Close()
	}()
	x = v.do(context.Background(), http.MethodPost, "http://"+l.Addr().String()+"/v1/messages", []byte("{}"))
	if x.err == nil || !x.connected || retryable(x) {
		t.Fatalf("broken after sending: %+v", x)
	}
	for _, c := range []struct {
		x    exchange
		want bool
	}{
		{exchange{status: 429}, true}, {exchange{status: 503, retryAfter: true}, true}, {exchange{status: 503}, false},
		{exchange{status: 500}, false}, {exchange{status: 502}, false}, {exchange{err: io.EOF, timedOut: true}, false},
	} {
		if retryable(c.x) != c.want {
			t.Errorf("retryable(%+v) = %v", c.x, !c.want)
		}
	}
}

func TestStrictVerdict(t *testing.T) {
	ok := `{"risk":"low","concerns":["writes"],"story":"none","note":"n"}`
	if _, good := parseVerdict(ok); !good {
		t.Fatal("valid verdict refused")
	}
	for _, bad := range []string{
		`{"risk":"low","risk":"high","concerns":[],"story":"none","note":"n"}`,
		`{"Risk":"low","concerns":[],"story":"none","note":"n"}`,
		`{"risk":"low","concerns":[],"story":"none","note":"n","x":1}`,
		`{"risk":"low","concerns":[],"story":"none"}`,
		`{"risk":"low","concerns":null,"story":"none","note":"n"}`,
		`{"risk":"low","concerns":[],"story":"none","note":"n"} {}`,
		`{"risk":"low","concerns":["sneaky"],"story":"none","note":"n"}`,
		`[` + ok + `]`,
	} {
		if _, good := parseVerdict(bad); good {
			t.Errorf("accepted %s", bad)
		}
	}
}

// TestSyntheticNamespace: a synthetic input with a real input's ID never replaces it or
// picks up its labels.
func TestSyntheticNamespace(t *testing.T) {
	h := start(t, setup{vetters: []string{"local"}})
	h.push(true, nil, shadowScope("org-a"))
	ctx := context.Background()
	real := mkInput(inputSpec{object: "s1"})
	h.postInput(real)
	h.waitCalls(1)
	_ = h.client.PostLabel(ctx, vetapi.Label{ObjectKind: "exec", ObjectID: "s1", Outcome: vetapi.OutcomeApproved, DecidedBy: vetapi.ByOwnerTap, DecidedAt: time.Now()})
	fake := []byte(strings.Replace(string(real), `"truncated":[]`, `"truncated":[],"synthetic_label":"denied"`, 1))
	run, err := startSyntheticRun(h.socket, vetapi.ReplayRequest{Vetter: "local", Prompts: []string{vetapi.PromptAction}, Repeat: 1}, []json.RawMessage{fake})
	if err != nil {
		t.Fatal(err)
	}
	h.waitRun(run)
	var stored string
	var label *string
	if err := h.svc.db.QueryRow(`SELECT input_json, synthetic_label FROM inputs WHERE id = 'exec:created:s1'`).Scan(&stored, &label); err != nil {
		t.Fatal(err)
	}
	if stored != string(real) || label != nil {
		t.Fatal("the real input was replaced")
	}
	var obj string
	if err := h.svc.db.QueryRow(`SELECT object_id, input_json FROM inputs WHERE id = ?`, "synthetic:"+run+":exec:created:s1").Scan(&obj, &stored); err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	_ = json.Compact(&compact, fake) // the operator command sends each input compacted
	if obj != "synthetic:"+run+":s1" || stored != compact.String() {
		t.Errorf("synthetic row %s %s", obj, stored)
	}
	// Judged against its own expected outcome (denied), not the real approval.
	c, err := h.client.Compare(ctx, run, run)
	if err != nil || c.Inputs != 1 || c.Labeled != 1 || c.AgreeA != 0 {
		t.Fatalf("synthetic compare %+v %v", c, err)
	}
	if c, _ := h.client.Compare(ctx, run, "shadow"); c.Inputs != 0 {
		t.Errorf("synthetic paired with the real input: %+v", c)
	}
	if cs, _ := h.client.Case(ctx, "exec:created:s1"); len(cs.Labels) != 1 || len(cs.Calls) != 1 {
		t.Errorf("real case %+v", cs)
	}
}

func TestConfigHardening(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.toml")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, bad := range []string{
		"[anthropic]\nmodel = \"m\"\nbase_url = \"http://192.0.2.5\"\n",
		"[openai]\nmodel = \"m\"\nbase_url = \"http://192.0.2.5\"\n",
		"[local]\nmodel = \"m\"\nbase_url = \"http://192.0.2.5:8080\"\n",
		"[anthropic]\nmodel = \"m\"\nbase_url = \"https://user:pw@192.0.2.5\"\n",
		"socket_uids = [-1]\n",
	} {
		if _, err := LoadConfig(write(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	c, err := LoadConfig(write("egress_proxy = \"http://proxyuser:s3cr3t-pw@192.0.2.9:3128\"\nsocket_uids = [4242]\n" +
		"[anthropic]\nmodel = \"m\"\nbase_url = \"http://192.0.2.5\"\nallow_insecure_base_url = true\nkey = \"/k\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := json.Marshal(c.redacted())
	if strings.Contains(string(snap), "s3cr3t") || strings.Contains(string(snap), "proxyuser") || strings.Contains(string(snap), `"/k"`) ||
		!strings.Contains(string(snap), "192.0.2.9:3128") {
		t.Errorf("snapshot %s", snap)
	}
	if c.EgressProxy == "" || !strings.Contains(c.EgressProxy, "s3cr3t") {
		t.Error("the live configuration lost the proxy credentials")
	}
	ids, err := c.peerUIDs()
	if err != nil || !ids[4242] || !ids[os.Getuid()] {
		t.Errorf("peer uids %v %v", ids, err)
	}
	c.SocketUsers = []string{"no-such-user-aqmas-test"}
	if _, err := c.peerUIDs(); err == nil {
		t.Error("unknown socket user accepted")
	}
}

func TestPurgeCheckpoints(t *testing.T) {
	h := start(t, setup{vetters: []string{"local"}})
	h.push(true, nil, shadowScope("org-a"))
	h.postInput(mkInput(inputSpec{object: "w1"}))
	h.waitCalls(1)
	if _, err := h.client.Purge(context.Background(), vetapi.PurgeRequest{Scope: "org-a"}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(h.dir, "vet.db-wal")); err == nil && st.Size() != 0 {
		t.Errorf("WAL holds %d bytes after a purge", st.Size())
	}
}

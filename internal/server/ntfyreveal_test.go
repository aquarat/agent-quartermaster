//go:build linux

package server

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/vauth"
)

// The ntfy topic URL is shown only after a passkey tap of its own (decision
// 261201-234500-03): the signed text names the topic's host, the answer goes to that session
// only (no-store), and the reveal is audited and announced with the host, never the URL; the
// URL is never logged.

type ntfyRevealer struct {
	t     *testing.T
	webDo func(method, path string, body, out any) int
	auth  *vauth.Authenticator
}

// viewHost is ntfy.host as the page reads it: what it sends to the challenge.
func (n ntfyRevealer) viewHost() string {
	n.t.Helper()
	var v api.Notifications
	mustStatus(n.t, "notifications", n.webDo("GET", "/api/ui/notifications", nil, &v), 200)
	return v.Ntfy.Host
}

// reveal runs the whole ceremony with the view's host and returns the answer.
func (n ntfyRevealer) reveal() (map[string]string, int) {
	n.t.Helper()
	cr, st := n.challenge(n.viewHost())
	if st != 200 {
		return nil, st
	}
	var out map[string]string
	return out, n.finish(cr, &out)
}

func (n ntfyRevealer) challenge(host string) (tapResp, int) {
	n.t.Helper()
	var cr tapResp
	st := n.webDo("POST", "/api/ui/notifications/ntfy/reveal/challenge", map[string]string{"host": host}, &cr)
	return cr, st
}

func (n ntfyRevealer) finish(cr tapResp, out any) int {
	n.t.Helper()
	as, err := n.auth.AssertOptions(cr.PublicKey)
	requireNoError(n.t, err)
	return n.webDo("POST", "/api/ui/notifications/ntfy/reveal/finish", map[string]any{"challenge_id": cr.ChallengeID, "assertion": as}, out)
}

// run checks one broker: no topic, the wrong host, the signed text (want: its exact keys),
// the answer, the audit row, the notice, single use and a topic changed in between.
func (n ntfyRevealer) run(nt *fakeNtfy, setTopic func(string), audit func() string, want map[string]any) {
	t := n.t
	t.Helper()
	if _, st := n.challenge("127.0.0.1"); st != 409 {
		t.Fatalf("reveal without a topic: %d", st)
	}
	topic := strings.Replace(nt.start(t), "/topic", "/aqmas-sentinel-topic-5e1f?auth=QmFzaWMgc2VudGluZWw", 1)
	setTopic(topic)
	host := n.viewHost()
	if host != "127.0.0.1" {
		t.Fatalf("view host %q", host)
	}
	if _, st := n.challenge("ntfy.example.net"); st != 409 {
		t.Fatalf("a host the topic does not have: %d", st)
	}
	cr, st := n.challenge(host)
	mustStatus(t, "challenge", st, 200)
	var c map[string]any
	requireNoError(t, json.Unmarshal([]byte(cr.Canonical), &c))
	want["host"] = host
	for k, v := range want {
		if c[k] != v {
			t.Fatalf("signed %s = %v, want %v (%s)", k, c[k], v, cr.Canonical)
		}
	}
	// Nothing about the topic beyond its host is handed out before the tap: not the URL, not
	// a hash of it (which a short topic could be guessed from, offline and unannounced).
	if len(c) != len(want)+2 || c["nonce"] == nil || c["issued_at"] == nil || strings.Contains(cr.Canonical, "sentinel") || strings.Contains(cr.Canonical, sha256Hex([]byte(topic))) || strings.Contains(cr.Canonical, "topic_sha256") {
		t.Fatalf("signed text %s", cr.Canonical)
	}
	var out map[string]string
	mustStatus(t, "finish", n.finish(cr, &out), 200)
	if out["topic_url"] != topic || out["host"] != host {
		t.Fatalf("answer %v", out)
	}
	if d := audit(); !strings.HasPrefix(d, "host="+host+" passkey=") || strings.Contains(d, "sentinel") {
		t.Fatalf("audit %q", d)
	}
	if b := nt.waitFor(t, "the ntfy topic was shown on the approval page"); strings.Contains(b, "sentinel") {
		t.Fatalf("notice %q", b)
	}
	// One tap, one reveal.
	if st := n.finish(cr, nil); st/100 == 2 {
		t.Fatal("a challenge was used twice")
	}
	// A topic changed between the challenge and the tap is not shown: on another host, and
	// on the same host (aqmasd notice-topic with a new topic name), which only the challenge
	// record (it holds the topic's hash, server side) tells apart.
	for _, next := range []string{"https://ntfy.example.net/aqmas-other-topic", strings.Replace(topic, "aqmas-sentinel-topic-5e1f", "aqmas-sentinel-topic-6a2b", 1)} {
		setTopic(topic)
		cr, st = n.challenge(host)
		mustStatus(t, "challenge", st, 200)
		setTopic(next)
		if st := n.finish(cr, nil); st != 409 {
			t.Fatalf("finish after a change to %s: %d", next, st)
		}
	}
	// A port, upper case and an IDN host: the page sends back the host the view showed and
	// gets the topic (the host it shows, the signed one and the checked one are one string).
	for _, u := range []string{"https://ntfy.example.net:8443/aqmas-a", "https://NTFY.Example.NET/aqmas-b", "https://xn--bcher-kva.example/aqmas-c", "https://bücher.example:4443/aqmas-d"} {
		setTopic(u)
		out, st := n.reveal()
		if st != 200 || out["topic_url"] != u || out["host"] != n.viewHost() {
			t.Fatalf("%s: %d %v (view %q)", u, st, out, n.viewHost())
		}
	}
}

// Before organisations (an unsealed broker without them): every passkey is the owner's.
func TestNtfyRevealUnsealed(t *testing.T) {
	var nt fakeNtfy
	logs := &syncBuffer{}
	e := newEnvWith(t, testConfig(t.TempDir()), func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	e.setupOwner()
	r := ntfyRevealer{t, e.webDo, e.auth}
	r.run(&nt, e.s.notify.SetTopic, func() string {
		var d string
		requireNoError(t, e.s.store.DB().QueryRow(`SELECT detail FROM audit WHERE action='ntfy_reveal'`).Scan(&d))
		return d
	}, map[string]any{"v": float64(3), "object": "notifications", "action": "ntfy-reveal", "id": "ntfy"})
	if strings.Contains(logs.String(), "sentinel") {
		t.Fatal("the topic URL was logged")
	}
	// Only with a session.
	e.sess = ""
	mustStatus(t, "no session", e.webDo("POST", "/api/ui/notifications/ntfy/reveal/challenge", map[string]string{"host": "ntfy.example.net"}, nil), 401)
}

// A sealed broker with organisations: the signed text names the installation and epoch, and
// a session whose passkey is not the owner's is refused by takeReview, as for every review.
func TestNtfyRevealSealed(t *testing.T) {
	var nt fakeNtfy
	v := newVault(t)
	r := ntfyRevealer{t, v.web, v.auth}
	var fields map[string]any // the installation and epoch as the page sees them
	raw, _ := json.Marshal(v.s.reviewFields("notifications", "ntfy-reveal", "ntfy"))
	requireNoError(t, json.Unmarshal(raw, &fields))
	r.run(&nt, v.s.notify.SetTopic, func() string {
		var d string
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT detail FROM audit WHERE action='ntfy_reveal'`).Scan(&d))
		return d
	}, map[string]any{"v": float64(3), "object": "notifications", "action": "ntfy-reveal", "id": "ntfy", "installation": fields["installation"], "epoch": fields["epoch"]})
	if strings.Contains(v.logs.String(), "sentinel") {
		t.Fatal("the topic URL was logged")
	}
}

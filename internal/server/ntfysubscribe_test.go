//go:build linux

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/server/vauth"
)

// The address phones subscribe at (decision 261202-142518-01): one server-side rule for the
// value, and a change only with an owner passkey tap over a v3 text naming the old address,
// the new one and the revision it makes; audited and announced; stale and replayed taps
// refused.

func TestNormalSubscribeAddress(t *testing.T) {
	for in, want := range map[string]string{
		"":                                     "",
		"https://ntfy.example.com":             "https://ntfy.example.com",
		"https://ntfy.example.com/":            "https://ntfy.example.com",
		"HTTPS://NTFY.Example.COM//":           "https://ntfy.example.com",
		"https://ntfy.example.com:443/":        "https://ntfy.example.com",
		"http://192.0.2.7:80":                  "http://192.0.2.7",
		"http://192.0.2.7:8080/":               "http://192.0.2.7:8080",
		"https://example.com/ntfy/":            "https://example.com/ntfy",
		"https://example.com/a/b.c_d~e-f":      "https://example.com/a/b.c_d~e-f",
		"https://[2001:DB8:0:0::1]:8443/":      "https://[2001:db8::1]:8443",
		"https://xn--bcher-kva.example":        "https://xn--bcher-kva.example",
		"http://ntfy.example.com:8443/ntfy//":  "http://ntfy.example.com:8443/ntfy",
		"https://ntfy.sh":                      "https://ntfy.sh",
		"https://ntfy-1.example.com:65535/x.y": "https://ntfy-1.example.com:65535/x.y",
		"https://127.0.0.1":                    "https://127.0.0.1",
		"https://ntfy.0xample.com":             "https://ntfy.0xample.com",
		"https://ntfy.example.1com":            "https://ntfy.example.1com",
		"https://[::1.2.3.4]":                  "https://[::102:304]",
	} {
		got, err := normalSubscribeAddress(in)
		if err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"ntfy.example.com",
		"ftp://ntfy.example.com",
		"javascript:alert(1)",
		"https://",
		"https:///x",
		"https://user:pass@ntfy.example.com",
		"https://user@ntfy.example.com",
		"https://ntfy.example.com/?auth=QmFzaWM",
		"https://ntfy.example.com?",
		"https://ntfy.example.com/#x",
		"https://ntfy.example.com/a b",
		"https://bücher.example",
		"https://ntfy.example.com/%41",
		"https://ntfy.example.com/../x",
		"https://ntfy.example.com/./x",
		"https://ntfy.example.com/a//b",
		"https://ntfy.example.com:0",
		"https://ntfy.example.com:65536",
		"https://ntfy.example.com:08443",
		"https://ntfy.example.com:",
		"https://ntfy_example.com",
		"https://ntfy.example.com.",
		"https://-ntfy.example.com",
		"https://[fe80::1%25eth0]",
		"https://[192.0.2.7]",
		// A browser would name another host than the text signed.
		"https://[::ffff:1.2.3.4]",
		"https://[::FFFF:192.0.2.7]:8443",
		"https://[0:0:0:0:0:ffff:c000:207]",
		"https://0x7f.1",
		"https://0x7f000001",
		"https://2130706433",
		"https://127.1",
		"https://192.0.2.07",
		"https://ntfy.example.123",
		"https://ntfy.0x1",
		"https://ntfy.example.com/\x00",
		"https://ntfy.example.com/" + strings.Repeat("a", 240),
	} {
		if got, err := normalSubscribeAddress(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestNtfySubscribeStoreRevision(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	q := e.s.store.Q()
	if a, rev, err := q.NtfySubscribe(ctx); a != "" || rev != 0 || err != nil {
		t.Fatalf("before the table: %q %d %v", a, rev, err)
	}
	if err := q.PutNtfySubscribe(ctx, 2, "https://ntfy.example.com"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("revision 2 over nothing: %v", err)
	}
	requireNoError(t, q.PutNtfySubscribe(ctx, 1, "https://ntfy.example.com"))
	for _, rev := range []int{1, 3} {
		if err := q.PutNtfySubscribe(ctx, rev, "https://ntfy.example.org"); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("revision %d over 1: %v", rev, err)
		}
	}
	requireNoError(t, q.PutNtfySubscribe(ctx, 2, ""))
	if a, rev, err := q.NtfySubscribe(ctx); a != "" || rev != 2 || err != nil {
		t.Fatalf("cleared: %q %d %v", a, rev, err)
	}
}

type ntfySubscriber struct {
	ntfyRevealer
	audits func() []string
	db     func(q string, args ...any)
}

func (n ntfySubscriber) view() api.NtfyView {
	n.t.Helper()
	var v api.Notifications
	mustStatus(n.t, "notifications", n.webDo("GET", "/api/ui/notifications", nil, &v), 200)
	return v.Ntfy
}

func (n ntfySubscriber) challenge(old, new string, rev int) (tapResp, int) {
	n.t.Helper()
	var cr tapResp
	st := n.webDo("POST", "/api/ui/notifications/ntfy/subscribe-at/challenge", api.NtfySubscribeChange{Old: old, New: new, Revision: rev}, &cr)
	return cr, st
}

func (n ntfySubscriber) finish(cr tapResp, out any) int {
	n.t.Helper()
	as, err := n.auth.AssertOptions(cr.PublicKey)
	requireNoError(n.t, err)
	return n.webDo("POST", "/api/ui/notifications/ntfy/subscribe-at/finish", map[string]any{"challenge_id": cr.ChallengeID, "assertion": as}, out)
}

// change runs the whole ceremony from what the view shows.
func (n ntfySubscriber) change(new string) (api.NtfySubscribeChanged, int) {
	n.t.Helper()
	v := n.view()
	var out api.NtfySubscribeChanged
	cr, st := n.challenge(v.SubscribeAt, new, v.SubscribeRevision)
	if st != 200 {
		return out, st
	}
	return out, n.finish(cr, &out)
}

// run checks one broker; want holds the signed text's fixed keys (the installation and epoch
// on a sealed broker).
func (n ntfySubscriber) run(nt *fakeNtfy, setTopic func(string), want map[string]any) {
	t := n.t
	t.Helper()
	const pub = "https://ntfy.example.com"
	if v := n.view(); v.SubscribeAt != "" || v.SubscribeRevision != 0 || v.Configured {
		t.Fatalf("initial view %+v", v)
	}
	// Setting it needs a topic; the value is checked before anything else is.
	if _, st := n.challenge("", pub, 0); st != 409 {
		t.Fatalf("without a topic: %d", st)
	}
	setTopic(strings.Replace(nt.start(t), "/topic", "/aqmas-sentinel-topic-77c1", 1))
	for _, bad := range []string{"https://ntfy.example.com/", "HTTPS://ntfy.example.com", "https://u:p@ntfy.example.com", "https://ntfy.example.com?auth=x", "ntfy.example.com"} {
		if _, st := n.challenge("", bad, 0); st != 400 {
			t.Fatalf("%q: %d", bad, st)
		}
	}
	if _, st := n.challenge("", "", 0); st != 400 {
		t.Fatalf("nothing changes: %d", st)
	}
	for _, stale := range []api.NtfySubscribeChange{{Old: "", New: pub, Revision: 1}, {Old: "https://ntfy.example.org", New: pub, Revision: 0}} {
		if _, st := n.challenge(stale.Old, stale.New, stale.Revision); st != 409 {
			t.Fatalf("stale %+v: %d", stale, st)
		}
	}

	// Set: the signed text names exactly old, new and the next revision.
	cr, st := n.challenge("", pub, 0)
	mustStatus(t, "challenge", st, 200)
	var c map[string]any
	requireNoError(t, json.Unmarshal([]byte(cr.Canonical), &c))
	want["old"], want["new"], want["revision"] = "", pub, float64(1)
	for k, v := range want {
		if c[k] != v {
			t.Fatalf("signed %s = %v, want %v (%s)", k, c[k], v, cr.Canonical)
		}
	}
	if len(c) != len(want)+2 || c["nonce"] == nil || c["issued_at"] == nil || strings.Contains(cr.Canonical, "sentinel") {
		t.Fatalf("signed text %s", cr.Canonical)
	}
	var out api.NtfySubscribeChanged
	mustStatus(t, "finish", n.finish(cr, &out), 200)
	if out != (api.NtfySubscribeChanged{SubscribeAt: pub, Revision: 1}) {
		t.Fatalf("answer %+v", out)
	}
	if v := n.view(); v.SubscribeAt != pub || v.SubscribeRevision != 1 || !v.Configured {
		t.Fatalf("view %+v", v)
	}
	if a := n.audits(); len(a) != 1 || !strings.HasPrefix(a[0], "old=none new="+pub+" revision=1 passkey=") || strings.Contains(a[0], "sentinel") {
		t.Fatalf("audit %q", a)
	}
	if b := nt.waitFor(t, "phones now subscribe to ntfy at "+pub+" (was none)"); !strings.Contains(b, "If this was not you") {
		t.Fatalf("notice %q", b)
	}
	// Replayed: refused, nothing changes.
	if st := n.finish(cr, nil); st/100 == 2 {
		t.Fatal("a challenge was used twice")
	}
	if len(n.audits()) != 1 {
		t.Fatal("a replay was audited")
	}

	// Stale: two challenges over revision 1; the first applied makes the other stale.
	a, st := n.challenge(pub, "https://ntfy.example.org", 1)
	mustStatus(t, "challenge a", st, 200)
	b, st := n.challenge(pub, "http://192.0.2.7:8080", 1)
	mustStatus(t, "challenge b", st, 200)
	mustStatus(t, "finish b", n.finish(b, nil), 200)
	if st := n.finish(a, nil); st != 409 {
		t.Fatalf("a stale change: %d", st)
	}
	if v := n.view(); v.SubscribeAt != "http://192.0.2.7:8080" || v.SubscribeRevision != 2 {
		t.Fatalf("after the stale tap: %+v", v)
	}

	// A wrong canonical: the tap signed one text, the record holds another (the assertion's
	// challenge is the SHA-256 of the text): refused, nothing changes.
	cr, st = n.challenge("http://192.0.2.7:8080", pub, 2)
	mustStatus(t, "challenge", st, 200)
	n.db(`UPDATE challenges SET canonical=? WHERE id=?`, strings.Replace(cr.Canonical, pub, "https://ntfy.example.net", 1), cr.ChallengeID)
	if st := n.finish(cr, nil); st/100 == 2 {
		t.Fatal("a tap over another text was applied")
	}
	if v := n.view(); v.SubscribeAt != "http://192.0.2.7:8080" {
		t.Fatalf("after a wrong canonical: %+v", v)
	}

	// A reveal's tap does not change the address, and a change's tap reveals nothing.
	rc, st := n.ntfyRevealer.challenge(n.viewHost())
	mustStatus(t, "reveal challenge", st, 200)
	if st := n.finish(rc, nil); st != 400 {
		t.Fatalf("a reveal tap at subscribe-at: %d", st)
	}
	cr, st = n.challenge("http://192.0.2.7:8080", pub, 2)
	mustStatus(t, "challenge", st, 200)
	var shown map[string]string
	if st := n.ntfyRevealer.finish(cr, &shown); st/100 == 2 || shown["topic_url"] != "" {
		t.Fatalf("a change tap at reveal: %d %v", st, shown)
	}
	// The record's object ID on its own: the right action signed, a challenge recorded for
	// another object (here a reveal's): refused, nothing changes.
	cr, st = n.challenge("http://192.0.2.7:8080", pub, 2)
	mustStatus(t, "challenge", st, 200)
	n.db(`UPDATE challenges SET object_id=? WHERE id=?`, ntfyRevealObject(pub), cr.ChallengeID)
	if st := n.finish(cr, nil); st != 400 {
		t.Fatalf("a change recorded for another object: %d", st)
	}
	if v := n.view(); v.SubscribeAt != "http://192.0.2.7:8080" || v.SubscribeRevision != 2 {
		t.Fatalf("after another object: %+v", v)
	}

	// Cleared: the same flow with "", also once no topic is configured.
	setTopic("")
	if out, st := n.change(""); st != 200 || out.SubscribeAt != "" || out.Revision != 3 {
		t.Fatalf("clear: %d %+v", st, out)
	}
	if a := n.audits(); len(a) != 3 || !strings.HasPrefix(a[2], "old=http://192.0.2.7:8080 new=none revision=3 passkey=") {
		t.Fatalf("audit %q", a)
	}
	if v := n.view(); v.SubscribeAt != "" || v.SubscribeRevision != 3 || v.Configured {
		t.Fatalf("view %+v", v)
	}
	if _, st := n.change(pub); st != 409 {
		t.Fatalf("set without a topic: %d", st)
	}
}

func TestNtfySubscribeUnsealed(t *testing.T) {
	var nt fakeNtfy
	e := newEnv(t)
	e.setupOwner()
	db := e.s.store.DB()
	n := ntfySubscriber{ntfyRevealer: ntfyRevealer{t, e.webDo, e.auth}, audits: func() []string { return auditDetails(t, db, "ntfy_subscribe_at") }, db: func(q string, args ...any) {
		_, err := db.Exec(q, args...)
		requireNoError(t, err)
	}}
	n.run(&nt, e.s.notify.SetTopic, map[string]any{"v": float64(3), "object": "notifications", "action": "ntfy-subscribe-at", "id": "ntfy"})
	// The broker kept publishing to its topic: the address is only what the page shows.
	e.s.notify.SetTopic(strings.Replace(nt.start(t), "/topic", "/aqmas-sentinel-topic-77c1", 1))
	_, st := n.change("https://ntfy.example.com")
	mustStatus(t, "set again", st, 200)
	mustStatus(t, "ntfy test", e.webDo("POST", "/api/ui/notifications/ntfy/test", map[string]any{}, nil), 200)
	e.sess = ""
	mustStatus(t, "no session", e.webDo("POST", "/api/ui/notifications/ntfy/subscribe-at/challenge", api.NtfySubscribeChange{New: "https://ntfy.example.com"}, nil), 401)
}

func TestNtfySubscribeSealed(t *testing.T) {
	var nt fakeNtfy
	v := newVault(t)
	db := v.s.store.DB()
	var fields map[string]any
	raw, _ := json.Marshal(v.s.reviewFields("notifications", ntfySubscribeAction, "ntfy"))
	requireNoError(t, json.Unmarshal(raw, &fields))
	n := ntfySubscriber{ntfyRevealer: ntfyRevealer{t, v.web, v.auth}, audits: func() []string { return auditDetails(t, db, "ntfy_subscribe_at") }, db: func(q string, args ...any) {
		_, err := db.Exec(q, args...)
		requireNoError(t, err)
	}}
	n.run(&nt, v.s.notify.SetTopic, map[string]any{"v": float64(3), "object": "notifications", "action": "ntfy-subscribe-at", "id": "ntfy", "installation": fields["installation"], "epoch": fields["epoch"]})
}

// auditDetails lists the details of one audit action, oldest first.
func auditDetails(t *testing.T, db *sql.DB, action string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT detail FROM audit WHERE action=? ORDER BY id`, action)
	requireNoError(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		requireNoError(t, rows.Scan(&d))
		out = append(out, d)
	}
	requireNoError(t, rows.Err())
	return out
}

// With organisations, only the owner changes it: an approver's session is refused at the
// challenge (403), and the owner's challenge signed with an approver's passkey is refused at
// the finish (takeReview); nothing changes and nothing is audited.
func TestNtfySubscribeOwnerOnly(t *testing.T) {
	var nt fakeNtfy
	e := newEnv(t)
	e.setupOwner()
	owner, approver := e.auth, vauth.New(testBase)
	e.addPasskey(approver, "approver")
	organise(t, e)
	db := e.s.store.DB()
	for _, q := range []string{
		`INSERT INTO people VALUES('p-approver',x'0102030405060708','Approver',0)`,
		`UPDATE passkey_people SET person_id='p-approver' WHERE passkey_id=(SELECT max(id) FROM passkeys)`,
	} {
		_, err := db.Exec(q)
		requireNoError(t, err)
	}
	if !e.s.store.Q().Scoped() {
		t.Fatal("not organised")
	}
	e.s.notify.SetTopic(strings.Replace(nt.start(t), "/topic", "/aqmas-sentinel-topic-77c1", 1))
	n := ntfySubscriber{ntfyRevealer: ntfyRevealer{t, e.webDo, owner}}
	const pub = "https://ntfy.example.com"

	// The owner's challenge, signed with the approver's passkey.
	cr, st := n.challenge("", pub, 0)
	mustStatus(t, "owner challenge", st, 200)
	n.auth = approver
	if st := n.finish(cr, nil); st != 403 {
		t.Fatalf("finish signed by an approver: %d", st)
	}
	// The approver's own session.
	e.auth = approver
	e.login()
	if _, st := n.challenge("", pub, 0); st != 403 {
		t.Fatalf("approver challenge: %d", st)
	}
	if _, st := n.ntfyRevealer.challenge(n.viewHost()); st != 403 {
		t.Fatalf("approver reveal challenge: %d", st)
	}
	if v := n.view(); v.SubscribeAt != "" || v.SubscribeRevision != 0 {
		t.Fatalf("changed by an approver: %+v", v)
	}
	if a := auditDetails(t, db, "ntfy_subscribe_at"); len(a) != 0 {
		t.Fatalf("audited: %q", a)
	}
	// The owner still can.
	e.auth = owner
	e.login()
	n.auth = owner
	if out, st := n.change(pub); st != 200 || out.SubscribeAt != pub {
		t.Fatalf("owner: %d %+v", st, out)
	}
}

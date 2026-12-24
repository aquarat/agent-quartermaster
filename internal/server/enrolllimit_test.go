package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// enrollFrom posts an enrollment to the agent API as the TCP peer addr.
func enrollFrom(t *testing.T, e *env, addr, name string) (int, api.EnrollResponse) {
	t.Helper()
	_, csr := newCSR(t, name)
	b, err := json.Marshal(api.EnrollRequest{Hostname: name, CSRPEM: csr, PollToken: strings.Repeat("t", 40)})
	requireNoError(t, err)
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(b))
	r.RemoteAddr, r.TLS = addr, &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	e.s.AgentHandler().ServeHTTP(w, r)
	var out api.EnrollResponse
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestEnrollSource(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":            "192.0.2.7",
		"::ffff:192.0.2.7":     "192.0.2.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2::1":      "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
	} {
		if got := enrollSource(in); got != want {
			t.Fatalf("%s: %s, want %s", in, got, want)
		}
	}
}

// The per-source limit on unauthenticated enrollments counts an IPv6 /64 as one source, and
// counts what the owner refused in the last hour: refusing does not free a place the same
// source fills again at once. An attempt the limits refuse writes nothing.
func TestEnrollmentLimitsBySource(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta"))) // approved: it does not count
	rc, _, st := e.request(c, "db-1", "alice", 0)
	mustStatus(t, "request", st, 201)

	var first api.EnrollResponse
	for i, a := range []string{"[2001:db8:0:1::a]:1000", "[2001:db8:0:1:ffff::b]:2000", "[2001:db8:0:1:1:2:3:4]:3000"} {
		st, er := enrollFrom(t, e, a, "six-"+strconv.Itoa(i))
		mustStatus(t, "enroll from "+a, st, 201)
		if i == 0 {
			first = er
		}
	}
	// Another address of the same /64 is the same source.
	if st, _ := enrollFrom(t, e, "[2001:db8:0:1:aaaa:bbbb:cccc:dddd]:4000", "six-x"); st != 429 {
		t.Fatalf("a fourth enrollment from one /64: HTTP %d", st)
	}
	// Another /64 is another; so is each IPv4 address.
	st, _ = enrollFrom(t, e, "[2001:db8:0:2::a]:1000", "six-other")
	mustStatus(t, "another /64", st, 201)
	for i := range MaxPendingEnrollsPerIP {
		st, _ = enrollFrom(t, e, "192.0.2.1:1000", "four-"+strconv.Itoa(i))
		mustStatus(t, "enroll over IPv4", st, 201)
	}
	if st, _ := enrollFrom(t, e, "192.0.2.1:2000", "four-x"); st != 429 {
		t.Fatalf("a fourth enrollment from one IPv4 address: HTTP %d", st)
	}
	st, _ = enrollFrom(t, e, "192.0.2.2:1000", "four-other")
	mustStatus(t, "another IPv4 address", st, 201)

	// Refused by the limits: nothing is written. The request above is past its expiry now, and
	// an enrollment's transaction would have marked it expired.
	e.clock.Advance(11 * time.Minute)
	audited := func() (n int) {
		requireNoError(t, e.s.store.DB().QueryRow(`SELECT count(*) FROM audit`).Scan(&n))
		return n
	}
	before := audited()
	if st, _ := enrollFrom(t, e, "192.0.2.1:3000", "four-y"); st != 429 {
		t.Fatalf("over the limit: HTTP %d", st)
	}
	var status string
	requireNoError(t, e.s.store.DB().QueryRow(`SELECT status FROM requests WHERE id=?`, rc.ID).Scan(&status))
	if status != api.StatusPending || audited() != before {
		t.Fatalf("a refused enrollment attempt wrote to the store: request %s", status)
	}

	// The owner refuses one: its source has no place again until the hour is over.
	mustStatus(t, "deny", e.approve("/api/ui/enrollments/"+first.ID, "decide", api.ChallengeRequest{Action: "deny"}), 200)
	if st, _ := enrollFrom(t, e, "[2001:db8:0:1::a]:1000", "six-again"); st != 429 {
		t.Fatalf("after a refusal, the same source: HTTP %d", st)
	}
	st, _ = enrollFrom(t, e, "192.0.2.3:1000", "four-third")
	mustStatus(t, "a source with nothing refused", st, 201)
	e.clock.Advance(time.Hour)
	st, _ = enrollFrom(t, e, "[2001:db8:0:1::a]:1000", "six-again")
	mustStatus(t, "an hour later", st, 201)
}

// The limit on all waiting enrollments, from several sources.
func TestEnrollmentLimitInAll(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	n := 0
	for src := 1; n < MaxPendingEnrolls; src++ {
		for i := 0; i < MaxPendingEnrollsPerIP && n < MaxPendingEnrolls; i++ {
			st, _ := enrollFrom(t, e, "198.51.100."+strconv.Itoa(src)+":1000", "h-"+strconv.Itoa(n))
			mustStatus(t, "enroll", st, 201)
			n++
		}
	}
	if st, _ := enrollFrom(t, e, "198.51.100.200:1000", "one-more"); st != 429 {
		t.Fatalf("enrollment %d: HTTP %d", MaxPendingEnrolls+1, st)
	}
}

// The holder of a poll token waits with a few polls at most.
func TestEnrollmentPollsAtOnce(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	_, er := enrollFrom(t, e, "192.0.2.1:1000", "waiter")
	poll := func(wait string) int {
		r := httptest.NewRequest("GET", "/v1/enroll/"+er.ID+"?wait="+wait, nil)
		r.TLS = &tls.ConnectionState{}
		r.Header.Set(api.EnrollTokenHeader, strings.Repeat("t", 40))
		w := httptest.NewRecorder()
		e.s.AgentHandler().ServeHTTP(w, r)
		return w.Code
	}
	var wg sync.WaitGroup
	for range maxEnrollPolls {
		wg.Go(func() {
			if st := poll("2s"); st != http.StatusOK {
				t.Errorf("a waiting poll: HTTP %d", st)
			}
		})
	}
	// Once the waiting polls are in, one more is refused; when they return there is room again.
	for range 200 {
		e.s.enrollPolls.mu.Lock()
		open := e.s.enrollPolls.open[er.ID]
		e.s.enrollPolls.mu.Unlock()
		if open == maxEnrollPolls {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := poll("0"); st != http.StatusTooManyRequests {
		t.Fatalf("poll %d at once: HTTP %d", maxEnrollPolls+1, st)
	}
	wg.Wait()
	if st := poll("0"); st != http.StatusOK {
		t.Fatalf("after the polls returned: HTTP %d", st)
	}
}

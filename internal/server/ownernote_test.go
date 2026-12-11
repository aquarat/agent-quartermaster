package server

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

func TestCleanOwnerNote(t *testing.T) {
	ok := map[string]string{
		"":                           "",
		"  Not part of the brief.  ": "Not part of the brief.",
		"line one\r\nline two":       "line one\nline two",
		"Ünïcödé — fine":             "Ünïcödé — fine",
		strings.Repeat("x", 500):     strings.Repeat("x", 500),
	}
	for in, want := range ok {
		if got, err := cleanOwnerNote(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{
		strings.Repeat("x", 501),
		"bell\a",
		"esc\x1b[31mred",
		"bidi ‮ override",
		"isolate ⁦x⁩",
		"line separator",
		"\xff\xfe",
		strings.Repeat("a\n", 11),
	} {
		if _, err := cleanOwnerNote(in); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

// The owner's reason for a denial reaches the agent that asked, and the audit; it goes only
// with a refusal, and a malformed one is refused before the tap is spent.
func TestOwnerNoteOnDenial(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	host := e.agentClient(ptr(e.enrollHost("build-box")))
	r1, _, _ := e.request(host, "db-1", "alice", 600)
	path := "/api/ui/requests/" + r1.ID

	// On an approval: refused, and nothing is decided.
	ca, st := e.challenge(path, api.ChallengeRequest{Action: "approve"})
	mustStatus(t, "challenge", st, 200)
	as, _ := e.auth.AssertOptions(ca.PublicKey)
	mustStatus(t, "approve with a reason", e.webDo("POST", path+"/decide", api.DecideRequest{ChallengeID: ca.ChallengeID, Assertion: as, Note: "why not"}, nil), 400)
	if rs, _ := e.status(host, r1.ID, ""); rs.Status != "pending" || rs.OwnerNote != "" {
		t.Fatalf("after a refused reason on approve: %+v", rs)
	}

	cd, st := e.challenge(path, api.ChallengeRequest{Action: "deny"})
	mustStatus(t, "challenge", st, 200)
	as, _ = e.auth.AssertOptions(cd.PublicKey)
	// Malformed: refused before the challenge is used, so the same tap still works.
	mustStatus(t, "control characters", e.webDo("POST", path+"/decide", api.DecideRequest{ChallengeID: cd.ChallengeID, Assertion: as, Note: "a\x1b[2Jb"}, nil), 400)
	mustStatus(t, "deny with a reason", e.webDo("POST", path+"/decide", api.DecideRequest{ChallengeID: cd.ChallengeID, Assertion: as, Note: "  That machine is not part of the brief.\n"}, nil), 200)
	rs, _ := e.status(host, r1.ID, "")
	if rs.Status != "denied" || rs.DecisionNote != "denied by owner" || rs.OwnerNote != "That machine is not part of the brief." {
		t.Fatalf("agent's view: %+v", rs)
	}
	if a := e.audited("refusal_reason", "request:"+r1.ID); a == nil || a.Detail != "That machine is not part of the brief." {
		t.Fatalf("audit: %+v", a)
	}

	// A denial without a reason shows none.
	r2, _, _ := e.request(host, "db-1", "alice", 600)
	mustStatus(t, "plain deny", e.approve("/api/ui/requests/"+r2.ID, "decide", api.ChallengeRequest{Action: "deny"}), 200)
	if rs, _ := e.status(host, r2.ID, ""); rs.Status != "denied" || rs.OwnerNote != "" {
		t.Fatalf("plain denial: %+v", rs)
	}

	// A refused enrolment: the host that asked to join is told why.
	anon := e.agentClient(nil)
	_, csr := newCSR(t, "x")
	var er api.EnrollResponse
	agentDo(t, anon, "POST", e.agent.URL+"/v1/enroll", api.EnrollRequest{Hostname: "stranger", CSRPEM: csr}, &er)
	ce, st := e.challenge("/api/ui/enrollments/"+er.ID, api.ChallengeRequest{Action: "deny"})
	mustStatus(t, "enrol challenge", st, 200)
	as, _ = e.auth.AssertOptions(ce.PublicKey)
	mustStatus(t, "refuse with a reason", e.webDo("POST", "/api/ui/enrollments/"+er.ID+"/decide", api.DecideRequest{ChallengeID: ce.ChallengeID, Assertion: as, Note: "Unknown machine."}, nil), 200)
	var es api.EnrollStatus
	agentDo(t, anon, "GET", e.agent.URL+"/v1/enroll/"+er.ID, nil, &es)
	if es.Status != "denied" || es.OwnerNote != "Unknown machine." {
		t.Fatalf("enrolment: %+v", es)
	}
}

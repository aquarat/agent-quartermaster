//go:build linux

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/describe"
)

// The shared filter of text a host sends (internal/plaintext): every control, format and
// invisible character is refused, not only the direction overrides, and the refusal names it.
func TestSharedTextFilter(t *testing.T) {
	for _, s := range []string{"deploy the staging site", "caf\u00e9", "cafe\u0301", "\u65e5\u672c\u8a9e \u05e2\u05d1\u05e8\u05d9\u05ea", "\U0001f680 ship it", "a\u00a0b", ""} {
		if hasControl(s, false) || hasControl(s, true) || textNote(s, false) != "" {
			t.Errorf("%q is refused", s)
		}
	}
	for s, want := range map[string]string{
		"a\x1b[31mb":                 "character 2 is U+001B (escape)",
		"a\u009bb":                   "character 2 is U+009B (control character)",
		"a\u202eb":                   "character 2 is U+202E (bidirectional control)",
		"a\u2067b":                   "character 2 is U+2067 (bidirectional control)",
		"a\u2028b":                   "character 2 is U+2028 (line separator)",
		"pass\u200bword":             "character 5 is U+200B (zero width space)",
		"a\u200cb":                   "character 2 is U+200C (zero width non-joiner)",
		"\U0001f468\u200d\U0001f4bb": "character 2 is U+200D (zero width joiner, part of some emoji)",
		"a\u200eb":                   "character 2 is U+200E (left-to-right mark)",
		"a\u200fb":                   "character 2 is U+200F (right-to-left mark)",
		"a\u061cb":                   "character 2 is U+061C (Arabic letter mark)",
		"co\u00adoperate":            "character 3 is U+00AD (soft hyphen)",
		"a\u2060b":                   "character 2 is U+2060 (word joiner)",
		"\ufeffa":                    "character 1 is U+FEFF (byte order mark)",
		"a\ufff9b":                   "character 2 is U+FFF9 (format character)",
		"ok\U000e0041":               "character 3 is U+E0041 (tag character)",
		"\u26a0\ufe0f careful":       "character 2 is U+FE0F (variation selector, part of some emoji)",
		"a\U000e0100":                "character 2 is U+E0100 (variation selector)",
		"a\u3164b":                   "character 2 is U+3164 (invisible character)",
		"a\ue000b":                   "character 2 is U+E000 (private-use character)",
	} {
		if !hasControl(s, false) || !hasControl(s, true) {
			t.Errorf("%q is accepted", s)
		}
		if note := textNote(s, false); !strings.HasPrefix(note, "; "+want+": ") || !strings.HasSuffix(note, "; send the text without it") {
			t.Errorf("%q: note %q, want %q", s, note, want)
		}
	}
	if !hasControl("a\nb\tc", false) || hasControl("a\nb\tc", true) || !hasControl("a\rb", true) {
		t.Error("line feeds and tabs pass only where lines are allowed; a carriage return never")
	}
	// The filter for text that can no longer be refused uses the same list.
	if got := sanitizeLine("a\u202eb\u200bc\x1bd\U000e0041e\ufe0ff\ng", 100); got != "a b c d e f g" {
		t.Errorf("sanitizeLine = %q", got)
	}
}

// agentPost is one POST on the agent API with its answer's body: the error an agent reads.
func agentPost(t *testing.T, c *http.Client, url string, body any) (int, api.Error) {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var e api.Error
	if resp.StatusCode/100 != 2 {
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatalf("decode %q: %v", raw, err)
		}
	}
	return resp.StatusCode, e
}

// A request whose reason holds an invisible character is refused before anything is stored,
// in words that say which character and where: an agent that wrote an emoji with a joiner, or
// pasted text with a zero-width space, can send the reason again without it.
func TestRequestReasonNamesTheCharacter(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("build-box")))
	_, line := newSSHKey(t)
	ask := func(reason string) (int, api.Error) {
		return agentPost(t, c, e.agent.URL+"/v1/requests", api.AccessRequest{Kind: "ssh",
			SSH: &api.SSHRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line}, Reason: reason, Requester: api.Requester{Tool: "other", User: "alice"}})
	}
	for reason, want := range map[string]string{
		"restart\u200b nginx":               "character 8 is U+200B (zero width space)",
		"deploy \U0001f468\u200d\U0001f4bb": "character 9 is U+200D (zero width joiner, part of some emoji)",
		"\u26a0\ufe0f rotate the key":       "character 2 is U+FE0F (variation selector, part of some emoji)",
		"read the logs\U000e0049\U000e0047": "character 14 is U+E0049 (tag character)",
		"rollback \u202egnp.exe":            "character 10 is U+202E (bidirectional control)",
		"first line\nsecond\u2060 line":     "character 18 is U+2060 (word joiner)",
	} {
		st, er := ask(reason)
		if st != 400 || er.Code != "bad_request" || !strings.Contains(er.Message, want) {
			t.Errorf("%q: %d %+v, want 400 with %q", reason, st, er, want)
		}
		// The message is ASCII: a CLI of any version prints it whole.
		if strings.ContainsFunc(er.Message, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Errorf("%q: message %q", reason, er.Message)
		}
	}
	var n int
	if err := e.s.store.DB().QueryRow(`SELECT count(*) FROM requests`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d requests stored (%v)", n, err)
	}
	// Plain text in any script, an emoji without a joiner, and line breaks are accepted.
	if st, er := ask("caf\u00e9 d\u00e9ploiement \u65e5\u672c\u8a9e \U0001f680\nsecond line"); st != 201 {
		t.Fatalf("plain reason: %d %+v", st, er)
	}
	// An enrolment note (unauthenticated) follows the same rule.
	_, csr := newCSR(t, "new-box")
	st, er := agentPost(t, e.agentClient(nil), e.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: "new-box", CSRPEM: csr, Note: "ci runner\U000e0041", PollToken: testPollToken})
	if st != 400 || !strings.Contains(er.Message, "character 10 is U+E0041 (tag character)") {
		t.Errorf("enrolment note: %d %+v", st, er)
	}
}

// A description a host proposes reaches the owner's card: an invisible character in it is
// refused with the same words as in a reason. The owner's own text keeps the rule the page
// checks with (describe.Description.Problem).
func TestDescribeProposalRefusesHiddenCharacters(t *testing.T) {
	v := newVault(t)
	path := "client-a/paas/staging"
	for name, c := range map[string]struct {
		in   describe.ProposalRequest
		want string
	}{
		"text":       {describe.ProposalRequest{Text: str("Staging keys.\u200b")}, "text: character 14 is U+200B (zero width space)"},
		"text tags":  {describe.ProposalRequest{Text: str("Staging keys\nfor the site\U000e0041")}, "text: character 26 is U+E0041 (tag character)"},
		"fact label": {describe.ProposalRequest{Facts: &[]describe.Fact{fact("Own\u200der", "ops")}}, "fact label: character 4 is U+200D"},
		"fact value": {describe.ProposalRequest{Facts: &[]describe.Fact{fact("Owner", "ops\ufe0f")}}, "fact value: character 4 is U+FE0F"},
	} {
		c.in.Path = path
		if _, st, body := v.proposeDescription(v.agent, c.in); st != 400 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %s", name, st, body)
		}
	}
	if s := v.describeState(); len(s.Proposals) != 0 {
		t.Fatalf("stored: %+v", s.Proposals)
	}
	if _, st, body := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Text: str("Staging keys.\nCaf\u00e9 \U0001f680"), Facts: &[]describe.Fact{fact("Owner", "ops")}}); st != 200 {
		t.Fatalf("plain proposal: %d %s", st, body)
	}
}

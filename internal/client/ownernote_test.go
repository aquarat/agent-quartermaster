package client

import (
	"strings"
	"testing"
)

// The owner's reason reaches the agent word for word, marked as the owner's, on one line,
// and the MCP advice says to act on it.
func TestDecisionErrorOwnerNote(t *testing.T) {
	e := &DecisionError{Status: "denied", What: "request 01J", Note: "denied by owner", OwnerNote: "That machine is not part of the brief.\nWork on web-1 only."}
	want := `request 01J was denied: denied by owner. The owner's reason: "That machine is not part of the brief. / Work on web-1 only."`
	if e.Error() != want {
		t.Fatalf("got  %s\nwant %s", e.Error(), want)
	}
	if got := (&DecisionError{Status: "denied", What: "request 01J", OwnerNote: "esc\x1b[31m"}).Error(); strings.ContainsRune(got, 0x1b) {
		t.Fatalf("control character reached the terminal: %q", got)
	}
	out := mcpFailure(e, "")
	if !strings.Contains(out, "The owner's reason") || !strings.Contains(out, "act on the owner's reason") || !strings.Contains(out, "exit code: 3") {
		t.Fatalf("MCP text: %s", out)
	}
	if out := mcpFailure(&DecisionError{Status: "denied", What: "request 01J"}, ""); !strings.Contains(out, "Do not rephrase and retry; tell the owner") {
		t.Fatalf("MCP text without a reason: %s", out)
	}
}

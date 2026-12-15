package client

import (
	"strings"
	"testing"
)

func TestParseTreeWrite(t *testing.T) {
	for arg, want := range map[string]string{
		"fleet/autoupgrade=off":                                  `"off"`,
		`fleet/autoupgrade="off"`:                                `"off"`,
		"catalogue/acme/policy/default_seconds=900":              `900`,
		"catalogue/acme/policy/indefinite=false":                 `false`,
		"catalogue/acme/rules/web/api/scopes/cf.read/auto=false": `false`,
	} {
		w, err := ParseTreeWrite(arg)
		if err != nil || string(w.Value) != want || !strings.HasPrefix(arg, w.Path+"=") {
			t.Errorf("ParseTreeWrite(%q) = %+v, %v", arg, w, err)
		}
	}
	for _, arg := range []string{"fleet/autoupgrade", "=off", "fleet/autoupgrade=", "fleet/../audit=off", "fleet/autoupgrade=Off", "fleet/autoupgrade=two words", "fleet/autoupgrade=1.5", "secrets/x=1"} {
		if _, err := ParseTreeWrite(arg); err == nil {
			t.Errorf("ParseTreeWrite(%q) accepted", arg)
		}
	}
}

func TestTreeMCPTools(t *testing.T) {
	names := map[string]bool{}
	for _, n := range mcpToolNames() {
		names[n] = true
	}
	for _, want := range []string{"aqmas_tree_read", "aqmas_tree_request", "aqmas_tree_propose", "aqmas_tree_end"} {
		if !names[want] {
			t.Errorf("MCP lacks %s", want)
		}
	}
}

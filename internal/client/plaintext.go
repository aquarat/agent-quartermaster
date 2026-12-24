package client

import "github.com/aquarat/agent-quartermaster/internal/plaintext"

// hidden reports whether r is a character plain text may not hold (internal/plaintext: control,
// format and invisible characters). It is what sanitize replaces in everything the CLI prints
// that somebody else wrote, and what a --why may not contain: the broker refuses the same
// characters, so the CLI says so before it asks.
func hidden(r rune) bool { return plaintext.Hidden(r) }

// plainLine is s on one line with every character plain text may not hold written as ⟨U+XXXX⟩
// (bytes that are not UTF-8 as U+FFFD): for text this machine reports about itself, which is
// shown to the owner and decides nothing.
func plainLine(s string) string { return plaintext.Line(s) }

// whyNote ends the refusal of a --why by naming the character that is why and where it is
// ("" when the text holds none and the refusal has another cause).
func whyNote(why string) string {
	if p := plaintext.Problem(why, false); p != "" {
		return "; " + p
	}
	return ""
}

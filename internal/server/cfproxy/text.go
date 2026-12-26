package cfproxy

import (
	"strconv"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/plaintext"
)

// Text a caller wrote (a hostname in a body, a path) on its way into an audit row or a notice
// to the owner. The call was made or refused before either is written, so nothing can be
// refused here: the text is written so that it cannot read as anything but itself.

// hostWord is a tunnel hostname as an audit row and a notice show it. The name is whatever the
// caller wrote in the body: a plain DNS name stands as it is; anything else is quoted, with
// every character outside printable ASCII escaped, so that spaces, brackets, line breaks and
// invisible characters in it cannot read as part of the line around it.
func hostWord(h string) string {
	if p, ok := hostOf(h); ok && p == h {
		return h
	}
	return strconv.QuoteToASCII(h)
}

// auditLine is the detail of an audit row: one line, with every character plain text may not
// hold (internal/plaintext) written as ⟨U+XXXX⟩, cut to at most max bytes without splitting a
// character.
func auditLine(s string, max int) string {
	s = plaintext.Line(s)
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

// noticePathMax is how much of a path a notice quotes: the words after it (why the call was
// refused) must still fit in the notice.
const noticePathMax = 120

// noticePath is a call's path as a notice shows it: cut to noticePathMax bytes, with "…" when
// it was longer. The escaped path holds URL characters only (normalise), so a cut never splits
// a character.
func noticePath(p string) string {
	if len(p) > noticePathMax {
		return p[:noticePathMax] + "…"
	}
	return p
}

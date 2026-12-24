// Package plaintext is the one rule for text that somebody else wrote and a person or an agent
// will read: which characters it may not hold, how text that holds one is refused, and how
// text that can no longer be refused is written so that the character shows.
//
// The characters are the ones that draw nothing, or change how their neighbours are drawn:
// control characters, the Unicode format characters (category Cf: zero-width characters,
// direction marks and controls, the soft hyphen, the byte order mark, tag characters),
// private-use characters, the line and paragraph separators, variation selectors and the
// fillers that render as nothing. Text holding one is not what it looks like: a word no
// search finds, a line that reads in another order, or words a program reads and a person
// does not see.
//
// The approval page has the same list (web/src/format.ts, visibleText). The cases both are
// checked against are in test/vectors/plaintext.json.
package plaintext

import (
	"fmt"
	"strings"
	"unicode"
)

// extra are the characters outside the general categories Cc, Cf, Co, Cs, Zl and Zp that the
// rule covers as well: the combining grapheme joiner, the Hangul and Khmer fillers, the
// Mongolian free variation selectors, both blocks of variation selectors and the whole tag
// block (its unassigned code points included).
var extra = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x034f, Hi: 0x034f, Stride: 1},
		{Lo: 0x115f, Hi: 0x1160, Stride: 1},
		{Lo: 0x17b4, Hi: 0x17b5, Stride: 1},
		{Lo: 0x180b, Hi: 0x180f, Stride: 1},
		{Lo: 0x3164, Hi: 0x3164, Stride: 1},
		{Lo: 0xfe00, Hi: 0xfe0f, Stride: 1},
		{Lo: 0xffa0, Hi: 0xffa0, Stride: 1},
	},
	R32: []unicode.Range32{
		{Lo: 0xe0000, Hi: 0xe007f, Stride: 1},
		{Lo: 0xe0100, Hi: 0xe01ef, Stride: 1},
	},
}

// Hidden reports whether r is a character plain text may not hold. The line feed and the tab
// are among them: a caller that allows them says so (Find, Text).
func Hidden(r rune) bool {
	switch {
	case r < 0x20 || r == 0x7f:
		return true
	case r < 0x80:
		return false
	}
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp, extra)
}

// Find returns the first character of s that plain text may not hold and its position,
// counted in characters from 1. With lines, line feeds and tabs are allowed. ok is false when
// s holds none.
func Find(s string, lines bool) (r rune, at int, ok bool) {
	for _, r := range s {
		at++
		if lines && (r == '\n' || r == '\t') {
			continue
		}
		if Hidden(r) {
			return r, at, true
		}
	}
	return 0, 0, false
}

// Problem is why s is refused as plain text, in words for an error message that an agent can
// act on ("" when s is fine): which character, where, and what to do. The words are ASCII, so
// that a client of any version prints them as they are.
func Problem(s string, lines bool) string {
	r, at, ok := Find(s, lines)
	if !ok {
		return ""
	}
	form := "only one line without control, format or invisible characters is accepted"
	if lines {
		form = "only text without control, format or invisible characters is accepted (line feeds and tabs are)"
	}
	return fmt.Sprintf("character %d is U+%04X (%s): %s; send the text without it", at, r, name(r), form)
}

// name says what kind of character r is, for Problem.
func name(r rune) string {
	switch {
	case r == '\n':
		return "line feed"
	case r == '\r':
		return "carriage return"
	case r == '\t':
		return "tab"
	case r == 0x1b:
		return "escape"
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		return "control character"
	case r == 0xad:
		return "soft hyphen"
	case r == 0x61c:
		return "Arabic letter mark"
	case r == 0x200b:
		return "zero width space"
	case r == 0x200c:
		return "zero width non-joiner"
	case r == 0x200d:
		return "zero width joiner, part of some emoji"
	case r == 0x200e:
		return "left-to-right mark"
	case r == 0x200f:
		return "right-to-left mark"
	case r == 0x2028:
		return "line separator"
	case r == 0x2029:
		return "paragraph separator"
	case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
		return "bidirectional control"
	case r == 0x2060:
		return "word joiner"
	case r == 0xfeff:
		return "byte order mark"
	case r == 0xfe0f:
		return "variation selector, part of some emoji"
	case (r >= 0xfe00 && r <= 0xfe0e) || (r >= 0xe0100 && r <= 0xe01ef) || (r >= 0x180b && r <= 0x180d) || r == 0x180f:
		return "variation selector"
	case r >= 0xe0000 && r <= 0xe007f:
		return "tag character"
	case unicode.Is(unicode.Co, r):
		return "private-use character"
	case unicode.Is(extra, r):
		return "invisible character"
	}
	return "format character"
}

// Text returns multi-line text with every character plain text may not hold written as
// ⟨U+XXXX⟩ (line feeds and tabs are kept), and a run of more than two combining marks cut to
// two and ⟨…⟩: marks stack, and a long run draws over the lines around it. It is for text
// that is already stored or was already acted on, where refusing is no longer possible. The
// result is valid UTF-8. The page's visibleText gives the same result.
func Text(s string) string { return visible(s, true) }

// Line is Text for one line: a line feed and a tab are written as ⟨U+000A⟩ and ⟨U+0009⟩ too,
// so that nothing in s can start a line of its own in a record.
func Line(s string) string { return visible(s, false) }

func visible(s string, lines bool) string {
	// Bytes that are not UTF-8 become U+FFFD, as encoding/json would write them.
	s = strings.ToValidUTF8(s, "\ufffd")
	if !marked(s, lines) {
		return s
	}
	var b strings.Builder
	marks := 0
	for _, r := range s {
		switch {
		case lines && (r == '\n' || r == '\t'):
			b.WriteRune(r)
			marks = 0
		case Hidden(r):
			fmt.Fprintf(&b, "⟨U+%04X⟩", r)
			marks = 0
		case unicode.Is(unicode.M, r):
			if marks++; marks <= 2 {
				b.WriteRune(r)
			} else if marks == 3 {
				b.WriteString("⟨…⟩")
			}
		default:
			b.WriteRune(r)
			marks = 0
		}
	}
	return b.String()
}

// marked reports whether visible would change s (most text is returned as it is).
func marked(s string, lines bool) bool {
	marks := 0
	for _, r := range s {
		switch {
		case lines && (r == '\n' || r == '\t'):
			marks = 0
		case Hidden(r):
			return true
		case unicode.Is(unicode.M, r):
			if marks++; marks > 2 {
				return true
			}
		default:
			marks = 0
		}
	}
	return false
}

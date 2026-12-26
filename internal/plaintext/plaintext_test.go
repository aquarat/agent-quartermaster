package plaintext

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// The shared cases (test/vectors/plaintext.json): web/test/plaintext.test.ts checks the page's
// visibleText against the same file.
type vectorCase struct {
	Name      string `json:"name"`
	Text      string `json:"text"`
	At        int    `json:"at"`
	Code      string `json:"code"`
	AtLines   int    `json:"at_lines"`
	CodeLines string `json:"code_lines"`
	Visible   string `json:"visible"`
	Line      string `json:"line"`
}

func loadVectors(t *testing.T) []vectorCase {
	t.Helper()
	raw, err := os.ReadFile("../../test/vectors/plaintext.json")
	if err != nil {
		t.Fatal(err)
	}
	// The file writes every character the rule covers as an escape: it holds none itself.
	if r, at, bad := Find(string(raw), true); bad {
		t.Fatalf("the vector file holds U+%04X at character %d; write it as a JSON escape", r, at)
	}
	var v struct {
		About string       `json:"about"`
		Cases []vectorCase `json:"cases"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	return v.Cases
}

func found(s string, lines bool) (int, string) {
	r, at, ok := Find(s, lines)
	if !ok {
		return 0, ""
	}
	return at, fmt.Sprintf("U+%04X", r)
}

func TestSharedVectors(t *testing.T) {
	for _, c := range loadVectors(t) {
		if at, code := found(c.Text, false); at != c.At || code != c.Code {
			t.Errorf("%s: one line: refused %q at %d, want %q at %d", c.Name, code, at, c.Code, c.At)
		}
		if at, code := found(c.Text, true); at != c.AtLines || code != c.CodeLines {
			t.Errorf("%s: with lines: refused %q at %d, want %q at %d", c.Name, code, at, c.CodeLines, c.AtLines)
		}
		if got := Text(c.Text); got != c.Visible {
			t.Errorf("%s: Text = %q, want %q", c.Name, got, c.Visible)
		}
		if got := Line(c.Text); got != c.Line {
			t.Errorf("%s: Line = %q, want %q", c.Name, got, c.Line)
		}
		// What is shown holds nothing the rule covers, and showing it again changes nothing.
		if _, _, bad := Find(c.Visible, true); bad || Text(c.Visible) != c.Visible {
			t.Errorf("%s: the visible form is not plain: %q", c.Name, c.Visible)
		}
		if _, _, bad := Find(c.Line, false); bad || Line(c.Line) != c.Line {
			t.Errorf("%s: the one-line form is not plain: %q", c.Name, c.Line)
		}
		if (Problem(c.Text, false) == "") != (c.At == 0) || (Problem(c.Text, true) == "") != (c.AtLines == 0) {
			t.Errorf("%s: Problem and Find disagree", c.Name)
		}
	}
}

// Every character of general category Cc, Cf, Co, Zl or Zp is covered, whatever the Unicode
// version of the tables: the rule is the category, not a list of today's characters.
func TestHiddenCoversTheCategories(t *testing.T) {
	for _, tab := range []*unicode.RangeTable{unicode.Cc, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp} {
		for _, r16 := range tab.R16 {
			for r := rune(r16.Lo); r <= rune(r16.Hi); r += rune(r16.Stride) {
				if !Hidden(r) {
					t.Fatalf("U+%04X is not covered", r)
				}
			}
		}
		for _, r32 := range tab.R32 {
			for _, r := range []rune{rune(r32.Lo), rune(r32.Hi)} {
				if !Hidden(r) {
					t.Fatalf("U+%04X is not covered", r)
				}
			}
		}
	}
	for _, r := range "aZ09 ~\u00a0\u00e9\u0301\u4e2d\u05d0\u0627\U0001f680\u27e8\u2026\ufffd" {
		if Hidden(r) {
			t.Errorf("U+%04X is covered and should not be", r)
		}
	}
}

func TestProblemWords(t *testing.T) {
	for _, c := range []struct {
		text  string
		lines bool
		want  string
	}{
		{"fix \U0001f468\u200d\U0001f4bb build", false, "character 6 is U+200D (zero width joiner, part of some emoji): only one line without control, format or invisible characters is accepted; send the text without it"},
		{"\u26a0\ufe0f rotate", true, "character 2 is U+FE0F (variation selector, part of some emoji): only text without control, format or invisible characters is accepted (line feeds and tabs are); send the text without it"},
		{"a\nb", false, "character 2 is U+000A (line feed): only one line without control, format or invisible characters is accepted; send the text without it"},
		{"a\nb\tc", true, ""},
		{"plain", false, ""},
	} {
		if got := Problem(c.text, c.lines); got != c.want {
			t.Errorf("Problem(%q, %t) = %q, want %q", c.text, c.lines, got, c.want)
		}
	}
	// The words are ASCII whatever the character: a client of any version prints them whole.
	for _, s := range []string{"\x1b", "\r", "\t", "\x00", "\u009b", "\u00ad", "\u061c", "\u200b", "\u200c", "\u200e", "\u200f", "\u2028", "\u2029", "\u202e", "\u2067", "\u2060", "\ufeff", "\ufe00", "\U000e0041", "\ue000", "\u3164", "\ufff9"} {
		p := Problem(s, false)
		if p == "" || strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Errorf("Problem(%q) = %q", s, p)
		}
	}
}

func TestVisibleIsValidUTF8(t *testing.T) {
	for _, s := range []string{"ab\xffcd", "\xe2\x80", "ok \xf0\x9f\x9a", "a\xc0\u202eb"} {
		for _, got := range []string{Text(s), Line(s)} {
			if !utf8.ValidString(got) || !strings.Contains(got, "\ufffd") {
				t.Errorf("%q shown as %q", s, got)
			}
		}
	}
	if got := Line("a\xc0\u202eb"); got != "a\ufffd⟨U+202E⟩b" {
		t.Errorf("got %q", got)
	}
}

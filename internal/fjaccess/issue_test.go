package fjaccess

import (
	"strings"
	"testing"
)

// An issue is filed with its exact text: the card shows it and the passkey signs it. Nothing in
// it may be there without showing (internal/plaintext), and the refusal names the character.
func TestIssueTextIsPlain(t *testing.T) {
	ok := Issue{Repository: "aquarat/web", Title: "Caf\u00e9 build fails \U0001f680", Body: "Steps:\n\t1. run make\n\n\u65e5\u672c\u8a9e\n" + Footer("build-1", "ABC123"), Labels: []string{"bug"}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("a plain issue: %v", err)
	}
	for name, c := range map[string]struct {
		change func(*Issue)
		want   string
	}{
		"title, zero width space":   {func(i *Issue) { i.Title = "Build\u200b fails" }, "the title contains a control character or a line break; character 6 is U+200B (zero width space)"},
		"title, line break":         {func(i *Issue) { i.Title = "Build\nfails" }, "the title contains a control character or a line break; character 6 is U+000A (line feed)"},
		"title, override":           {func(i *Issue) { i.Title = "Build \u202efails" }, "character 7 is U+202E (bidirectional control)"},
		"body, tag characters":      {func(i *Issue) { i.Body = "See the log.\U000e0049\U000e0047" }, "the body contains a control character (only newlines and tabs are allowed); character 13 is U+E0049 (tag character)"},
		"body, emoji with a joiner": {func(i *Issue) { i.Body = "Thanks \U0001f468\u200d\U0001f4bb" }, "character 9 is U+200D (zero width joiner, part of some emoji)"},
		"body, variation selector":  {func(i *Issue) { i.Body = "\u26a0\ufe0f broken" }, "character 2 is U+FE0F (variation selector, part of some emoji)"},
		"body, left-to-right mark":  {func(i *Issue) { i.Body = "a\u200eb" }, "character 2 is U+200E (left-to-right mark)"},
		"body, carriage return":     {func(i *Issue) { i.Body = "a\rb" }, "character 2 is U+000D (carriage return)"},
		"label, filler":             {func(i *Issue) { i.Labels = []string{"bug\u3164"} }, "is not a label name"},
	} {
		i := ok
		c.change(&i)
		if err := i.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

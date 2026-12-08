package envset

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDraftCommitmentPinsExactEdit(t *testing.T) {
	b := Binding{Org: "org", Service: "svc", Set: "set", Revision: 3}
	e := Edit{Op: "import", Salt: bytes.Repeat([]byte{1}, 32), Entries: []Entry{{Name: "APP_TOKEN", Value: "a=b"}, {Name: "APP_URL", Value: "https://example.invalid"}}}
	want, err := e.Commit(b)
	if err != nil {
		t.Fatal(err)
	}
	e.Entries[0], e.Entries[1] = e.Entries[1], e.Entries[0]
	if v, _ := e.Commit(b); v != want {
		t.Fatal("order changed commitment")
	}
	for _, f := range []func(*Edit, *Binding){func(x *Edit, _ *Binding) { x.Salt[0] ^= 1 }, func(x *Edit, _ *Binding) { x.Entries[0].Value += "x" }, func(_ *Edit, x *Binding) { x.Set += "x" }, func(_ *Edit, x *Binding) { x.Revision++ }} {
		x, y := e, b
		x.Salt = slices.Clone(e.Salt)
		x.Entries = slices.Clone(e.Entries)
		f(&x, &y)
		if v, _ := x.Commit(y); v == want {
			t.Fatal("unbound edit")
		}
	}
	ops, _ := e.Changes([]string{"OLD_TOKEN", "APP_URL"})
	if ops != "APP_TOKEN:add,APP_URL:replace,OLD_TOKEN:remove" {
		t.Fatal(ops)
	}
}
func TestLiteralRefusalsDoNotEcho(t *testing.T) {
	for _, s := range []string{"path=sentinel", "APP_TOKEN='sentinel", "APP_TOKEN=\"sentinel\\x\"", "APP_TOKEN='sentinel' trailing", "APP_TOKEN=\"sentinel${HOME}\\", "APP_TOKEN=$(sentinel)", "APP_TOKEN=sentinel\nAPP_TOKEN=sentinel"} {
		if _, err := ParseFile([]byte(s)); err == nil || bytes.Contains([]byte(err.Error()), []byte("sentinel")) {
			t.Fatal("bad literal handling")
		}
	}
	for _, k := range []string{"LD_PRELOAD", "DYLD_LIBRARY_PATH", "BASH_ENV", "PROMPT_COMMAND", "AQMAS_CONFIG_DIR", "GIT_CONFIG_KEY", "ZDOTDIR"} {
		if Deliverable(k) {
			t.Fatalf("unsafe key %s", k)
		}
	}
}

func TestMergeEditAndQuotedDotenv(t *testing.T) {
	b := Binding{Org: "org", Service: "svc", Set: "set", Revision: 3}
	pem := "-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----\n"
	e := Edit{Op: "merge", Salt: bytes.Repeat([]byte{2}, 32), Entries: []Entry{{Name: "APP_KEY", Value: pem}}, Remove: []string{"OLD_TOKEN"}}
	want, err := e.Commit(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []func(*Edit){func(x *Edit) { x.Remove = nil }, func(x *Edit) { x.Remove = []string{"OLD_KEY"} }, func(x *Edit) { x.Entries = []Entry{{Name: "APP_KEY", Value: pem + "x"}} }, func(x *Edit) { x.Op = "import"; x.Remove = nil }} {
		x := e
		f(&x)
		if v, _ := x.Commit(b); v == want {
			t.Fatal("unbound merge")
		}
	}
	for _, x := range []Edit{{Op: "merge", Salt: e.Salt}, {Op: "merge", Salt: e.Salt, Entries: e.Entries, Remove: []string{"APP_KEY"}}, {Op: "merge", Salt: e.Salt, Remove: []string{"A_KEY", "A_KEY"}}, {Op: "put", Salt: e.Salt, Entries: e.Entries, Remove: []string{"OLD_TOKEN"}}} {
		if _, err := x.Commit(b); err == nil {
			t.Fatal("invalid merge accepted")
		}
	}
	ops, err := e.Changes([]string{"OLD_TOKEN", "KEEP_TOKEN"})
	if err != nil || ops != "APP_KEY:add,OLD_TOKEN:remove" {
		t.Fatal(ops, err)
	}
	if _, err = e.Changes([]string{"KEEP_TOKEN"}); err == nil {
		t.Fatal("removed a missing key")
	}
	got, err := e.Apply([]Entry{{Name: "KEEP_TOKEN", Value: "k"}, {Name: "OLD_TOKEN", Value: "o"}})
	if err != nil || !slices.Equal(got, []Entry{{Name: "APP_KEY", Value: pem}, {Name: "KEEP_TOKEN", Value: "k"}}) {
		t.Fatal(got, err)
	}
	file := "# comment\r\nAPP_URL=https://example.com/a\r\n\nAPP_KEY=\"-----BEGIN PRIVATE KEY-----\nAAAA\\nBBBB\n-----END PRIVATE KEY-----\n\"  \nAPP_SECRET='it''s'\n"
	if _, err := ParseFile([]byte(file)); err == nil {
		t.Fatal("text after a closing quote accepted")
	}
	file = "# comment\r\nAPP_URL=https://example.com/a\r\n\nAPP_KEY=\"-----BEGIN PRIVATE KEY-----\nAAAA\\nBBBB\n-----END PRIVATE KEY-----\n\"  \nAPP_SECRET='a \"$HOME\" \\n\nb'\nAPP_TOKEN=\"q\\\"\\\\\\t\"\nAPP_ID="
	entries, err := ParseFile([]byte(file))
	want2 := []Entry{{Name: "APP_URL", Value: "https://example.com/a"}, {Name: "APP_KEY", Value: pem}, {Name: "APP_SECRET", Value: "a \"$HOME\" \\n\nb"}, {Name: "APP_TOKEN", Value: "q\"\\\t"}, {Name: "APP_ID", Value: ""}}
	if err != nil || !slices.Equal(entries, want2) {
		t.Fatalf("%q %v", entries, err)
	}
	for _, quote := range []bool{false, true} {
		if _, err := FileBytes(entries[1:2], quote); err == nil || !bytes.Contains([]byte(err.Error()), []byte("aqmas run")) || bytes.Contains([]byte(err.Error()), []byte("AAAA")) {
			t.Fatal("file mode accepted or echoed a multi-line value")
		}
	}
	if out, err := FileBytes(entries[:1], false); err != nil || string(out) != "APP_URL=https://example.com/a\n" {
		t.Fatal("portable value refused")
	}
}

// CheckFile and ParseFile are one scanner: a file has no problems exactly
// when it imports, the names agree, and no problem repeats text of the file.
func TestCheckFileAgreesWithParseFileAndNeverEchoes(t *testing.T) {
	long := bytes.Repeat([]byte("x"), 8193)
	many := ""
	for i := 0; i < 65; i++ {
		many += "APP_K" + string(rune('A'+i/26)) + string(rune('A'+i%26)) + "=v\n"
	}
	files := []string{
		"", "\n\n", "# only a comment", "APP_TOKEN=sentinel\nAPP_URL=https://example.com/sentinel\n",
		"APP_TOKEN='sentinel\nline two'\r\nAPP_ID=\n", "APP_TOKEN=\"sentinel\\n\\\"q\\\"\"  \n# c\nAPP_KEY=sentinel",
		"path=sentinel", "sentinel", "SENTINEL=", "APP_TOKEN='sentinel", "APP_TOKEN=\"sentinel\\x\"", "APP_TOKEN='sentinel' trailing\nAPP_ID=ok",
		"APP_TOKEN=\"sentinel\\", "APP_TOKEN=$(sentinel)", "APP_TOKEN=sentinel\nAPP_TOKEN=sentinel", "APP_TOKEN= sentinel", "APP_TOKEN=sentinel#x",
		"sentinel_options=sentinel\nAPP_OK=1\nnot an assignment sentinel\nAPP_OK=2\nld_preload=sentinel\nAPP_LAST='sentinel\nsentinel'\n",
		"APP_TOKEN=" + string(long), "APP_TOKEN='sentinel\x00'", many, "APP_TOKEN=\xff",
	}
	for i, f := range files {
		entries, err := ParseFile([]byte(f))
		names, problems := CheckFile([]byte(f))
		if (err == nil) != (len(problems) == 0) {
			t.Errorf("file %d: ParseFile %v, CheckFile %v", i, err, problems)
		}
		if err == nil {
			got := make([]string, len(entries))
			for j, e := range entries {
				got[j] = e.Name
			}
			if !slices.Equal(got, names) {
				t.Errorf("file %d: names %v, parsed %v", i, names, got)
			}
		}
		for _, p := range problems {
			if s := p.String(); bytes.Contains([]byte(s), []byte("sentinel")) || bytes.Contains([]byte(s), []byte("SENTINEL")) || bytes.Contains([]byte(s), []byte("DATABASE")) || p.Line < 0 {
				t.Errorf("file %d: a problem repeats the file: %s", i, s)
			}
		}
	}
	// Every refused line is reported, with its own number, and the good keys are named.
	names, problems := CheckFile([]byte(files[17]))
	var lines []int
	for _, p := range problems {
		lines = append(lines, p.Line)
	}
	if !slices.Equal(names, []string{"APP_OK", "APP_LAST"}) || !slices.Equal(lines, []int{1, 3, 4, 5}) {
		t.Fatalf("names %v, problem lines %v: %v", names, lines, problems)
	}
	// After an unclosed quote nothing more can be checked, and the report says so.
	_, problems = CheckFile([]byte("APP_OK=1\nAPP_TOKEN='sentinel\nAPP_ID=2\n"))
	if len(problems) != 2 || problems[0].Line != 2 || problems[1].Line != 0 {
		t.Fatalf("unclosed quote: %v", problems)
	}
	// A refused name whose value is quoted (Forgejo #3): the value is read exactly
	// as it would be for an accepted name, its lines are skipped and never read
	// as assignments, and the check goes on after it, so one run lists every problem.
	for _, f := range []string{"bad_name='x\nAPP_SECRET_KEY=hunter2\n'\nAPP_ID=1\n", "APP_OK=1\nexport APP_X=\"a\nAPP_SECRET_KEY=hunter2\n\"\nAPP_ID=1\n", "ld_preload=\"a\\\"\nAPP_SECRET_KEY=hunter2\n\"\nAPP_ID=1\npath='b\nAPP_OTHER_KEY=x'\n"} {
		names, problems := CheckFile([]byte(f))
		if slices.Contains(names, "APP_SECRET_KEY") || slices.Contains(names, "APP_OTHER_KEY") || !slices.Contains(names, "APP_ID") || len(problems) == 0 {
			t.Errorf("%q: names %v problems %v", f, names, problems)
		}
		for _, p := range problems {
			if p.Line == 0 || bytes.Contains([]byte(p.Why), []byte("nothing after line")) {
				t.Errorf("%q: the check stopped: %v", f, problems)
			}
		}
		if _, err := ParseFile([]byte(f)); err == nil {
			t.Errorf("%q imports", f)
		}
	}
	if _, problems := CheckFile([]byte("ld_preload='a\nb'\npath=x\nbash_env=\"c\"\n")); len(problems) != 3 || problems[0].Line != 1 || problems[1].Line != 3 || problems[2].Line != 4 {
		t.Fatalf("every refused name is reported: %v", problems)
	}
	// A refused line whose quote is not where a quoted value starts, or whose quoted
	// value never closes, may open a value that runs on: nothing after it is read, so
	// no later line's "name" (value text) is printed.
	for _, f := range []string{"bad_name='x\nAPP_SECRET_KEY=hunter2\n", "A'B=\"x\nAPP_SECRET_KEY=hunter2\n\"\nAPP_ID=1\n", "ld_preload=\"a\\q\nAPP_SECRET_KEY=hunter2\n\"\nAPP_ID=1\n", "APP_A='a' 'b\nAPP_SECRET_KEY=hunter2\n'\n", "APP_A=it's\nAPP_SECRET_KEY=hunter2\n'\n"} {
		names, problems := CheckFile([]byte(f))
		if slices.Contains(names, "APP_SECRET_KEY") || slices.Contains(names, "APP_ID") || len(problems) != 2 || problems[1].Line != 0 || !bytes.Contains([]byte(problems[1].Why), []byte("nothing after line")) {
			t.Errorf("%q: names %v problems %v", f, names, problems)
		}
		if _, err := ParseFile([]byte(f)); err == nil {
			t.Errorf("%q imports", f)
		}
	}
}

// A checkout file holds bare values and, with --quote, single-quoted ones; ParseFile (the
// import) reads every file the writer produces back to the same entries, and nothing the
// writer refuses is a value import would turn into something else.
func TestFileBytesQuotesAndRoundTrips(t *testing.T) {
	cases := []struct {
		value, class string
	}{
		{"", FileBare}, {"https://example.net/a?b=c", FileQuote}, {"user@example.net:5432/db,x+y=z%40", FileBare},
		{"p@ss w0rd#1 `id` \"dq\" ;x&|<>(){}[]*?!~^", FileQuote}, {"  spaced  ", FileQuote}, {"tab\there", FileQuote},
		{"#leading", FileQuote}, {"ünïcødé ✓", FileQuote}, {"x # y", FileQuote}, {"\"", FileQuote}, {"`", FileQuote},
		{"it's", FileProcess}, {"back\\slash", FileProcess}, {"ends\\", FileProcess}, {"cost $5", FileProcess}, {"${HOME}", FileProcess},
		{"two\nlines", FileProcess}, {"cr\rhere", FileProcess}, {"bell\x07", FileProcess}, {"del\x7f", FileProcess},
	}
	for i, c := range cases {
		got, why := FileClass(c.value)
		if got != c.class || (got == FileProcess) != (why != "") {
			t.Fatalf("case %d: class %s (%s), want %s", i, got, why, c.class)
		}
		e := []Entry{{Name: "APP_VALUE", Value: c.value}}
		for _, quote := range []bool{false, true} {
			out, err := FileBytes(e, quote)
			var fr *FileRefusal
			switch {
			case c.class == FileBare || c.class == FileQuote && quote:
				if err != nil {
					t.Fatalf("case %d quote=%t: %v", i, quote, err)
				}
				back, err := ParseFile(out)
				if err != nil || !slices.Equal(back, e) {
					t.Fatalf("case %d quote=%t: %q read back as %q (%v)", i, quote, out, back, err)
				}
				if quote && c.class == FileQuote && !bytes.HasPrefix(out, []byte("APP_VALUE='")) {
					t.Fatalf("case %d: not single-quoted: %q", i, out)
				}
			case err == nil || !errors.As(err, &fr) || fr.Process != (c.class == FileProcess) || !slices.Equal(fr.Names, []string{"APP_VALUE"}):
				t.Fatalf("case %d quote=%t: %v", i, quote, err)
			case c.value != "" && strings.Contains(err.Error(), c.value):
				t.Fatalf("case %d: the refusal echoes the value", i)
			}
		}
	}
	// A whole set: bare stays bare, only what needs it is quoted.
	out, err := FileBytes([]Entry{{Name: "APP_ID", Value: "42"}, {Name: "APP_SECRET", Value: "a b#c"}}, true)
	if err != nil || string(out) != "APP_ID=42\nAPP_SECRET='a b#c'\n" {
		t.Fatalf("%q %v", out, err)
	}
	if err = (FileDelivery{Quote: []string{"A"}}).Refusal(true); err != nil {
		t.Fatal(err)
	}
	if err = (FileDelivery{Unknown: []string{"A"}}).Refusal(false); err != nil {
		t.Fatal("an unknown class refused before collection")
	}
	if err = (FileDelivery{Quote: []string{"A"}, Process: []string{"B"}}).Refusal(true); err == nil || !strings.Contains(err.Error(), "cannot deliver B") || strings.Contains(err.Error(), "A") && !strings.Contains(err.Error(), "aqmas run") {
		t.Fatal(err)
	}
}

// What set check says about checkout files agrees with the writer, by name only.
func TestFileNotesAgreeWithTheWriter(t *testing.T) {
	file := "APP_ID=42\nAPP_URL='https://example.net/x?a=b'\nAPP_PEM='-----BEGIN-----\nsentinel\n-----END-----'\nAPP_PW='pa$$'\n# c\nAPP_Q=\"it's\"\n"
	notes := FileNotes([]byte(file))
	want := []FileNote{{"APP_ID", FileBare, ""}, {"APP_URL", FileQuote, ""}, {"APP_PEM", FileProcess, "a line break"}, {"APP_PW", FileProcess, "a $"}, {"APP_Q", FileProcess, "a single quote"}}
	if !slices.Equal(notes, want) {
		t.Fatalf("%+v", notes)
	}
	entries, err := ParseFile([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range entries {
		_, err := FileBytes([]Entry{e}, true)
		if (err == nil) != (notes[i].Class != FileProcess) {
			t.Fatalf("%s: writer and notes disagree", e.Name)
		}
	}
	d := NewFileDelivery()
	for _, n := range notes {
		d.Add(n.Name, n.Class)
	}
	d.Add("APP_OLD", "")
	if !slices.Equal(d.Quote, []string{"APP_URL"}) || !slices.Equal(d.Process, []string{"APP_PEM", "APP_PW", "APP_Q"}) || !slices.Equal(d.Unknown, []string{"APP_OLD"}) {
		t.Fatalf("%+v", d)
	}
	if w := d.Without([]string{"APP_PW", "APP_OLD"}); !slices.Equal(w.Process, []string{"APP_PEM", "APP_Q"}) || w.Unknown == nil || len(w.Unknown) != 0 {
		t.Fatalf("%+v", w)
	}
}

// A host's glob or regex never makes the broker slow: runs of * collapse, a segment takes at
// most MaxGlobStars, matching is iterative (never exponential), and the regex program is
// bounded. The review's patterns (14 stars: 4.3 s; *a*a…z: 64 s; 62 stars: never) are
// refused or match at once.
func TestSelectorsPathological(t *testing.T) {
	long := strings.Repeat("a", 62) + "b"
	for g, ok := range map[string]bool{
		"acme/x/" + strings.Repeat("*", 62) + "c":  true, // collapses to *c
		"acme/x/" + strings.Repeat("*a", 12) + "z": false,
		"acme/x/*a*a*a*a*a*z":                      false,
		"acme/" + strings.Repeat("*?", 31) + "/x":  false,
		"acme/*a*a*a*z/x":                          true,
	} {
		if _, err := (Selectors{Globs: []string{g}}).Matcher(); (err == nil) != ok {
			t.Errorf("%q: %v", g, err)
		}
	}
	// Within the cap, the worst segment against the longest name matches in microseconds.
	m, err := (Selectors{Globs: []string{"acme/*a*a*a*z/" + "*a*a*a*z"}}).Matcher()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := (Selectors{Globs: []string{"acme/" + strings.Repeat("*", 40) + "a/*"}}).Matcher() // collapses to *a
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if m.Match("acme/" + long + "/" + long) {
			t.Fatal("matched")
		}
		if !m2.Match("acme/" + long + "a/x") {
			t.Fatal("collapsed run did not match")
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("1000 worst-case matches took %v", d)
	}
	// A regex whose program would be large is refused; a heavy but small one is compiled once.
	if _, err := (Selectors{Regex: "^acme/[a-z]{1000}[a-z]{1000}[a-z]{1000}$"}).Matcher(); err == nil || !strings.Contains(err.Error(), "too complex") {
		t.Fatalf("big program: %v", err)
	}
}

// The documented examples are accepted; the organisation prefix is enforced by construction;
// control and direction characters are refused.
func TestSelectorsRegex(t *testing.T) {
	for re, org := range map[string]string{
		"^acme/web/.*-credentials$":     "acme",
		"^acme/web/(api|worker)$":       "acme",
		"acme/stack/(web|worker)-creds": "acme",
		"^client-a/stack/.*$":           "client-a",
	} {
		m, err := (Selectors{Regex: re}).Matcher()
		if err != nil || m.Org != org {
			t.Errorf("%q: %v", re, err)
		}
	}
	m, err := (Selectors{Regex: "^acme/web/.*-credentials$"}).Matcher()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{"acme/web/api-credentials": true, "acme/web/api-credential": false, "other/web/api-credentials": false, "xacme/web/a-credentials": false} {
		if m.Match(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
	// An alternation cannot leave the organisation: it is inside ^ORG/(?:...)$.
	m, err = (Selectors{Regex: "acme/a|.*"}).Matcher()
	if err != nil || m.Match("other/x/y") || !m.Match("acme/x/y") {
		t.Fatalf("alternation escaped the organisation: %v", err)
	}
	// The re-check's escapes: REST is parsed on its own, so none can close a group, add an
	// alternative around the organisation or change its case; each is refused or stays in acme.
	for _, esc := range []string{`acme/a)|(.*`, `acme/x)|(?:other/.*`, `acme/\Qa\E)|(.*`, `acme/(?i)x)|((?i)ACME/.*`, `acme/(?i)x|.*`, `acme/a|(?i)ACME/.*`} {
		m, err := (Selectors{Regex: esc}).Matcher()
		if err != nil {
			continue
		}
		for _, p := range []string{"other/x/y", "ACME/x/y", "other/a", "acme"} {
			if m.Match(p) {
				t.Errorf("%q matches %s", esc, p)
			}
		}
	}
	m, err = (Selectors{Regex: "acme/(?i)WEB/.*"}).Matcher()
	if err != nil || !m.Match("acme/web/x") || m.Match("ACME/web/x") {
		t.Fatalf("case folding left REST: %v", err)
	}
	for _, bad := range []string{"acme/a\nb", "acme/a\x00", "acme/\u202eb", "acme/\u200eb", "acme/\u200fb", "acme/\u061cb", "acme/(", ".*", "^(acme)/x", "acme", `acme/a)|(.*`} {
		if _, err := (Selectors{Regex: bad}).Matcher(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

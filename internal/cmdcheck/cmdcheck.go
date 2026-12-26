// Package cmdcheck is the static analysis of a command an agent asks to run (docs/EXEC.md
// §5.1). It reads an argv, the shell scripts embedded in it (sh -c, ssh's remote command, a
// script on stdin) and reports findings: what the command does that the owner should know
// (destructive, persistence, credentials, network, service disruption) and what makes it hard
// to read (eval, substitutions, computed program names, obfuscation, size).
//
// The analysis can only add risk. A finding of severity high puts an exec request in the high
// tier; refuse turns it away before the owner is asked, with a message saying what to
// simplify. Nothing here ever lowers a tier or approves anything.
//
// The API is one function, Analyze (AnalyzeIn when the command names a working directory),
// and its Report. It is deterministic: the same command gives the same findings in the same
// order, so the broker can derive them again when it builds and checks the signed text.
package cmdcheck

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Severity of a finding, in increasing order.
type Severity string

const (
	Info   Severity = "info"   // shown on the card
	Warn   Severity = "warn"   // shown on the card, marked
	High   Severity = "high"   // shown; puts the request in the high tier
	Refuse Severity = "refuse" // the request is refused before the owner is asked
)

// Rank orders severities: info 1, warn 2, high 3, refuse 4; 0 for anything else.
func (s Severity) Rank() int {
	switch s {
	case Info:
		return 1
	case Warn:
		return 2
	case High:
		return 3
	case Refuse:
		return 4
	}
	return 0
}

// StdinWord is the Word of a finding about the bytes on stdin.
const StdinWord = -1

// Finding is one thing the analysis noticed. Word is the argv index the finding points into
// (StdinWord for stdin); Start and End are byte offsets within that word (or within stdin),
// Start <= End. A finding about a whole word spans all of it.
type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Word     int      `json:"word"`
	Start    int      `json:"start"`
	End      int      `json:"end"`
	// Message is the code's plain words (codes.json); never part of the signed text, where
	// the code stands for it.
	Message string `json:"message,omitempty"`
}

// Verdicts.
const (
	VerdictPlain      = "plain"      // an argv without an embedded script
	VerdictScript     = "script"     // a shell script was read and checked
	VerdictUnreadable = "unreadable" // refused: at least one refuse finding
)

// Report is the result of Analyze.
type Report struct {
	Findings []Finding `json:"findings"`
	Verdict  string    `json:"verdict"`
}

// Limits of the analysis; beyond them the command is refused.
const (
	MaxScriptBytes = 64 << 10 // one script: as much as stdin may carry (a -c word is at most 1 KiB)
	MaxNodes       = 60000    // syntax nodes over all scripts (a 64 KiB script of short commands)
	MaxDepth       = 3        // a script inside a script inside a script
	MaxWrappers    = 16       // wrapper programs in front of one command (env nice timeout ...)
	MaxNesting     = 10       // blocks, loops and substitutions inside each other
	WarnNesting    = 5
	MaxLineBytes   = 512 // one script line
	WarnLineBytes  = 160
	MaxPipeline    = 5  // stages before readability.long-pipeline
	MaxCommands    = 30 // simple commands in one script before readability.long-script
	// MaxFindings is the most findings a card shows (and the signed text carries). Notes of one
	// code are kept to MaxNotesPerCode first; only then does a command have too many.
	MaxFindings     = 32
	MaxNotesPerCode = 3
)

//go:embed codes.json
var codesJSON []byte

type codeInfo struct {
	Severity Severity `json:"severity"`
	Words    string   `json:"words"`
}

var codes = func() map[string]codeInfo {
	var d struct {
		Comment string              `json:"comment"`
		Codes   map[string]codeInfo `json:"codes"`
	}
	if err := json.Unmarshal(codesJSON, &d); err != nil {
		panic("cmdcheck: codes.json: " + err.Error())
	}
	for k, v := range d.Codes {
		if v.Severity.Rank() == 0 || v.Words == "" {
			panic("cmdcheck: codes.json: bad entry " + k)
		}
	}
	return d.Codes
}()

// Words is the plain sentence for a code ("" for an unknown code).
func Words(code string) string { return codes[code].Words }

// SeverityOf is a code's severity ("" for an unknown code).
func SeverityOf(code string) Severity { return codes[code].Severity }

// Max is the highest severity in the report ("" when there are no findings).
func (r Report) Max() Severity {
	var m Severity
	for _, f := range r.Findings {
		if f.Severity.Rank() > m.Rank() {
			m = f.Severity
		}
	}
	return m
}

// Refused: at least one refuse finding.
func (r Report) Refused() bool { return r.Max() == Refuse }

// High: at least one high finding and nothing refused; such a request is high tier.
func (r Report) High() bool { return r.Max() == High }

// Signed are the findings the owner sees and signs: all of them, when nothing is refused.
func (r Report) Signed() []Finding {
	if r.Refused() {
		return nil
	}
	return slices.Clone(r.Findings)
}

// RefusalMessage is the one-line explanation for an agent: the refuse findings (where and
// what), then how to write a command that passes. "" when nothing is refused.
func (r Report) RefusalMessage(argv []string, stdin []byte) string {
	if !r.Refused() {
		return ""
	}
	var parts []string
	for _, f := range r.Findings {
		if f.Severity == Refuse {
			parts = append(parts, f.WhereStdin(argv, stdin)+": "+f.Message)
		}
	}
	return "the command is too hard to read to put before the owner: " + strings.Join(parts, "; ") + ". " + Advice
}

// Advice is what to do about a refusal.
const Advice = "Write a plainer command: plain argv instead of sh -c where possible, no eval, no command substitution, " +
	"literal program names and paths, one step per request (split long pipelines and scripts). " +
	"See `aqmas guide`, \"Writing commands that pass\"."

// Where names the place a finding points at: "word 2 (rm)" or "stdin line 3".
func (f Finding) Where(argv []string) string {
	snip := func(s string) string {
		if len(s) > 60 {
			s = cut(s, 57) + "..."
		}
		return fmt.Sprintf("%q", s)
	}
	if f.Word == StdinWord {
		return fmt.Sprintf("stdin, bytes %d-%d", f.Start, f.End)
	}
	if f.Word < 0 || f.Word >= len(argv) {
		return "the command"
	}
	w := argv[f.Word]
	if f.Start == 0 && f.End == len(w) {
		return fmt.Sprintf("word %d %s", f.Word, snip(w))
	}
	if f.Start >= 0 && f.Start <= f.End && f.End <= len(w) {
		return fmt.Sprintf("word %d at %s", f.Word, snip(w[f.Start:f.End]))
	}
	return fmt.Sprintf("word %d", f.Word)
}

// WhereStdin is Where with the line of a stdin finding.
func (f Finding) WhereStdin(argv []string, stdin []byte) string {
	if f.Word != StdinWord || f.Start < 0 || f.End > len(stdin) || f.Start > f.End {
		return f.Where(argv)
	}
	line := 1 + bytes.Count(stdin[:f.Start], []byte("\n"))
	s := string(stdin[f.Start:f.End])
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i] + "..."
	}
	if len(s) > 60 {
		s = cut(s, 57) + "..."
	}
	return fmt.Sprintf("stdin line %d %q", line, s)
}

// cut shortens s to at most n bytes without splitting a UTF-8 character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// signedFinding is the canonical form of a finding: fixed key order, no message.
type signedFinding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Word     int      `json:"word"`
	Start    int      `json:"start"`
	End      int      `json:"end"`
}

// Encode is the canonical text of signed findings (the exec_analysis key): a compact JSON
// array of {code, severity, word, start, end} in the report's order; "[]" for none.
func Encode(fs []Finding) string {
	l := make([]signedFinding, 0, len(fs))
	for _, f := range fs {
		l = append(l, signedFinding{f.Code, f.Severity, f.Word, f.Start, f.End})
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// Decode parses and checks a canonical exec_analysis text against the command it is about:
// canonical encoding, known codes with their own severity, nothing refused, spans inside the
// argv word (or the stdin size), sorted and distinct, at most MaxFindings.
func Decode(text string, argv []string, stdinBytes int) ([]Finding, error) {
	var l []signedFinding
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if len(text) > 16<<10 || dec.Decode(&l) != nil || l == nil {
		return nil, errors.New("exec_analysis is not a list of findings")
	}
	out := make([]Finding, 0, len(l))
	for _, s := range l {
		f := Finding{Code: s.Code, Severity: s.Severity, Word: s.Word, Start: s.Start, End: s.End, Message: Words(s.Code)}
		c, ok := codes[s.Code]
		if !ok || c.Severity != s.Severity || s.Severity == Refuse {
			return nil, fmt.Errorf("exec_analysis: unknown code or wrong severity %q", s.Code)
		}
		size := stdinBytes
		if s.Word == StdinWord && stdinBytes <= 0 {
			return nil, errors.New("exec_analysis: a finding points at stdin, and there is none")
		}
		if s.Word != StdinWord {
			if s.Word < 0 || s.Word >= len(argv) {
				return nil, errors.New("exec_analysis: a finding points outside the command")
			}
			size = len(argv[s.Word])
		}
		if s.Start < 0 || s.Start > s.End || s.End > size {
			return nil, errors.New("exec_analysis: a finding's span is outside its word")
		}
		out = append(out, f)
	}
	if len(out) > MaxFindings || !slices.IsSortedFunc(out, compareFindings) || Encode(out) != text {
		return nil, errors.New("exec_analysis is not canonical")
	}
	for i := 1; i < len(out); i++ {
		if compareFindings(out[i-1], out[i]) == 0 {
			return nil, errors.New("exec_analysis lists a finding twice")
		}
	}
	return out, nil
}

// AnyHigh reports whether signed findings hold a high one (the analysis flag).
func AnyHigh(fs []Finding) bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.Severity == High })
}

// compareFindings orders findings by place (stdin first, then argv words), then code.
func compareFindings(a, b Finding) int {
	switch {
	case a.Word != b.Word:
		return a.Word - b.Word
	case a.Start != b.Start:
		return a.Start - b.Start
	case a.End != b.End:
		return a.End - b.End
	}
	return strings.Compare(a.Code, b.Code)
}

// Analyze checks a command: argv as the exec helper runs it (no shell), the env it sets and
// the exact bytes on its stdin (nil for none). env is accepted for completeness: its values
// reach the program literally, and are checked only for encoded blobs. The command runs in
// the login user's home directory (AnalyzeIn with no working directory).
func Analyze(argv []string, env []string, stdin []byte) Report {
	return AnalyzeIn("", argv, env, stdin)
}

// AnalyzeIn is Analyze for a command that runs in the working directory cwd: an absolute
// path, or "" for the login user's home directory, which is where the exec helper runs a
// command that names no other. The path rules read a relative path against it (.ssh/id_rsa in
// the home is ~/.ssh/id_rsa), so that a file is judged the same however it is spelled.
func AnalyzeIn(cwd string, argv []string, env []string, stdin []byte) Report {
	if !strings.HasPrefix(cwd, "/") {
		cwd = ""
	}
	a := &analyzer{funcs: map[string]bool{}, written: map[string]bool{}, cwd: cwd}
	ws := make([]cword, len(argv))
	for i, w := range argv {
		ws[i] = argvWord(i, w, cwd)
	}
	in := input{}
	if len(stdin) > 0 {
		in = input{kind: inTop, stdin: stdin}
	}
	a.simple(ws, in, 0)
	for _, e := range env {
		// env has no word index of its own: such a finding points at the program.
		if _, v, ok := strings.Cut(e, "="); ok && encodedBlob(v) && len(argv) > 0 {
			a.add("obfuscation.encoded-blob", span{0, 0, len(argv[0])})
		}
	}
	return a.report()
}

func (a *analyzer) report() Report {
	fs := a.findings
	for i := range fs {
		fs[i].Message = Words(fs[i].Code)
	}
	slices.SortFunc(fs, compareFindings)
	fs = slices.CompactFunc(fs, func(x, y Finding) bool { return compareFindings(x, y) == 0 })
	// Many notes of one kind (rm -r a1 ... a40) are summed up by the first few.
	notes := map[string]int{}
	fs = slices.DeleteFunc(fs, func(f Finding) bool {
		if f.Severity != Info {
			return false
		}
		notes[f.Code]++
		return notes[f.Code] > MaxNotesPerCode
	})
	r := Report{Findings: fs, Verdict: VerdictPlain}
	if a.scripts > 0 {
		r.Verdict = VerdictScript
	}
	if len(fs) > MaxFindings && !r.Refused() {
		r.Findings = append(r.Findings, Finding{Code: "limits.findings", Severity: Refuse, Word: 0, Start: 0, End: 0, Message: Words("limits.findings")})
		slices.SortFunc(r.Findings, compareFindings)
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Refused() {
		r.Verdict = VerdictUnreadable
	}
	return r
}

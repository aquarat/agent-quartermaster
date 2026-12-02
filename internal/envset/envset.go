// Package envset contains the shared public release contract and the local
// literal-value codec. Values are carried only by upload and collect.
package envset

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

const MaxBytes = 24 << 10

var nameRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var slug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func ValidPath(path string) bool {
	p := strings.Split(path, "/")
	return len(p) == 3 && slug.MatchString(p[0]) && slug.MatchString(p[1]) && slug.MatchString(p[2])
}

type Binding struct {
	Path            string   `json:"path"`
	Title           string   `json:"title"`
	Org             string   `json:"org"`
	Service         string   `json:"service"`
	Set             string   `json:"set"`
	Revision        int      `json:"revision"`
	ServiceRevision int      `json:"service_revision"`
	PolicyRevision  int      `json:"policy_revision"`
	Generation      int      `json:"admission_generation"`
	Enrollment      string   `json:"enrollment"`
	Host            string   `json:"host"`
	Class           string   `json:"class"`
	Names           []string `json:"names"`
	Default         int      `json:"default_seconds"`
	Soft            int      `json:"soft_cap_seconds"`
	Forever         bool     `json:"offers_indefinite"`
}
type Upload struct {
	Ticket     string `json:"ticket"`
	Edit       Edit   `json:"edit"`
	Commitment string `json:"commitment"`
}
type Entry struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Edit struct {
	Op      string  `json:"operation"`
	Salt    []byte  `json:"salt"`
	Entries []Entry `json:"entries"`
	// Remove is used by "merge" only (the web form): names deleted in the same
	// revision as Entries are added or replaced.
	Remove []string `json:"remove,omitempty"`
}
type Draft struct {
	Binding
	ID         string `json:"id"`
	Operation  string `json:"operation"`
	Commitment string `json:"commitment"`
	Changes    string `json:"changes"`
	Expires    int64  `json:"expires_at"`
}
type Release struct {
	Binding
	ID       string `json:"id"`
	Grant    string `json:"grant_id"`
	Mode     string `json:"mode"`
	Peer     string `json:"address"`
	Reason   string `json:"reason"`
	TTL      int    `json:"ttl_seconds"`
	Deadline int64  `json:"deadline"`
	Until    int64  `json:"not_after"`
	Status   string `json:"status"`
	Consumed bool   `json:"consumed"`
}

// Proposal is a host's request to store values (docs/API.md "Env proposals"):
// the binding the edit applies to (for a new set the proposed IDs, revision 0
// and no names), what it changes by name, and its state. It carries no value.
// The field order is the signed order: the page rebuilds the reviewed text
// from it.
type Proposal struct {
	Binding
	ID         string `json:"id"`
	Ref        string `json:"ref"`
	Operation  string `json:"operation"`
	Commitment string `json:"commitment"`
	Changes    string `json:"changes"`
	Reason     string `json:"reason"`
	Peer       string `json:"address"`
	NewService bool   `json:"new_service"`
	NewSet     bool   `json:"new_set"`
	Status     string `json:"status"`
	Created    int64  `json:"created_at"`
	Expires    int64  `json:"expires_at"`
	Result     int    `json:"result_revision"`
	// Dropped and Renamed (0.13.0) say what the owner changed when committing: names
	// not stored, and names stored under another name. Absent while pending (so the
	// record the owner signs is the one 0.11 defined) and when nothing was changed.
	Dropped []string `json:"dropped,omitempty"`
	Renamed []Rename `json:"renamed,omitempty"`
}

// ProposalCreate asks for a set (and, with ServiceID, a service) that does
// not exist yet; the host chooses the IDs so that its commitment covers them.
type ProposalCreate struct {
	ServiceID string `json:"service_id"`
	SetID     string `json:"set_id"`
	Title     string `json:"title"`
}

// ProposalRequest is the body of POST /v2/env/proposals.
type ProposalRequest struct {
	Path       string          `json:"path"`
	Reason     string          `json:"reason"`
	Edit       Edit            `json:"edit"`
	Commitment string          `json:"commitment"`
	Create     *ProposalCreate `json:"create"`
}

// Standing is a "don't ask again" rule the owner made while approving one
// release: later releases of the same set revision to the same host, from the
// same address, in the same delivery mode and within MaxTTL are approved
// without a tap until it expires or is revoked. It carries no value.
type Standing struct {
	Binding
	ID      string `json:"id"` // the release whose approval created it
	Mode    string `json:"mode"`
	Peer    string `json:"address"`
	MaxTTL  int    `json:"max_ttl_seconds"`
	Created int64  `json:"created_at"`
	Expires int64  `json:"expires_at"`
	Uses    int    `json:"uses"`
}

// StandingCapDefault is a set's "longest don't-ask-again" until the owner
// changes it; StandingCapMax is the most the owner can allow.
const (
	StandingCapDefault = 3600
	StandingCapMax     = 86400
)

type Collection struct {
	Release Release `json:"release"`
	Entries []Entry `json:"entries"`
	// Withheld (0.13.0) are the set's names that were not delivered because they are
	// blocked (names.go); the owner can rename or drop them in the Vault.
	Withheld []string `json:"withheld,omitempty"`
}

// Validate checks what a set may deliver: CheckEntries, and no blocked name.
func Validate(entries []Entry) error {
	if err := CheckEntries(entries); err != nil {
		return err
	}
	for _, e := range entries {
		if !Deliverable(e.Name) {
			return fmt.Errorf("%s is blocked: %s", e.Name, BlockReason(e.Name))
		}
	}
	return nil
}

// CheckEntries checks what an edit may send and a revision may hold: at most 64
// well-formed names, each once, with UTF-8 values of at most 8192 bytes without NUL, 24
// KiB together. A blocked name passes: it reaches the owner's card, which must drop or
// rename it (Resolve), and a stored one is withheld from delivery.
func CheckEntries(entries []Entry) error {
	if len(entries) > 64 {
		return errors.New("too many keys")
	}
	seen := map[string]bool{}
	size := 0
	for _, e := range entries {
		if !ValidName(e.Name) || seen[e.Name] {
			return errors.New("unsupported or duplicate environment name")
		}
		if len(e.Value) > 8192 || !utf8.ValidString(e.Value) || strings.ContainsRune(e.Value, 0) {
			return fmt.Errorf("unsupported value for %s", e.Name)
		}
		size += len(e.Name) + len(e.Value)
		seen[e.Name] = true
	}
	if size > MaxBytes {
		return errors.New("environment too large")
	}
	return nil
}
func Names(entries []Entry) []string {
	n := make([]string, len(entries))
	for i, e := range entries {
		n[i] = e.Name
	}
	slices.Sort(n)
	return n
}
func (e Edit) Commit(b Binding) (string, error) {
	if len(e.Salt) != 32 || CheckEntries(e.Entries) != nil || b.Revision < 0 || !(e.Op == "import" || e.Op == "merge" && len(e.Entries)+len(e.Remove) > 0 || e.Op == "put" && len(e.Entries) == 1 || e.Op == "unset" && len(e.Entries) == 1 && e.Entries[0].Value == "") {
		return "", errors.New("invalid edit")
	}
	if len(e.Remove) > 0 && (e.Op != "merge" || len(e.Remove) > 64) {
		return "", errors.New("invalid edit")
	}
	removed := slices.Clone(e.Remove)
	slices.Sort(removed)
	for i, n := range removed {
		if !nameRE.MatchString(n) || i > 0 && removed[i-1] == n || slices.ContainsFunc(e.Entries, func(x Entry) bool { return x.Name == n }) {
			return "", errors.New("invalid edit")
		}
	}
	h := sha256.New()
	add := func(p []byte) { h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(p)))); h.Write(p) }
	add([]byte("aqmas-env-edit-v1"))
	add(e.Salt)
	for _, s := range []string{b.Org, b.Service, b.Set} {
		add([]byte(s))
	}
	add(binary.BigEndian.AppendUint64(nil, uint64(b.Revision)))
	add([]byte(e.Op))
	entries := slices.Clone(e.Entries)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	for _, x := range entries {
		add([]byte(e.Op))
		add([]byte(x.Name))
		add([]byte(x.Value))
	}
	for _, n := range removed {
		add([]byte("remove"))
		add([]byte(n))
		add(nil)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (e Edit) Changes(old []string) (string, error) {
	present := map[string]bool{}
	var ops []string
	for _, x := range e.Entries {
		kind := "add"
		if slices.Contains(old, x.Name) {
			kind = "replace"
		}
		if e.Op == "unset" {
			if kind != "replace" {
				return "", errors.New("cannot unset missing key")
			}
			kind = "remove"
		}
		present[x.Name] = true
		ops = append(ops, x.Name+":"+kind)
	}
	for _, n := range e.Remove {
		if e.Op != "merge" || !slices.Contains(old, n) || present[n] {
			return "", errors.New("cannot remove missing key")
		}
		present[n] = true
		ops = append(ops, n+":remove")
	}
	if e.Op == "import" {
		for _, n := range old {
			if !present[n] {
				ops = append(ops, n+":remove")
			}
		}
	}
	slices.Sort(ops)
	return strings.Join(ops, ","), nil
}
func (e Edit) Apply(old []Entry) ([]Entry, error) {
	m := map[string]string{}
	if e.Op != "import" {
		for _, x := range old {
			m[x.Name] = x.Value
		}
	}
	for _, x := range e.Entries {
		if e.Op == "unset" {
			delete(m, x.Name)
		} else {
			m[x.Name] = x.Value
		}
	}
	for _, n := range e.Remove {
		delete(m, n)
	}
	out := make([]Entry, 0, len(m))
	for k, v := range m {
		out = append(out, Entry{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, CheckEntries(out)
}

// ParseFile reads the literal dotenv subset documented in docs/API.md
// ("Dotenv import"): NAME=value lines, blank lines and # comment lines.
// A value is bare (no quotes, backslash, $, backtick, # or surrounding
// space), single-quoted (literal; may span lines) or double-quoted (may span
// lines; only the escapes \n \r \t \\ \" are accepted). Nothing is ever
// expanded. Errors name the line, never its content.
func ParseFile(b []byte) ([]Entry, error) {
	if len(b) > MaxBytes+4096 || !utf8.Valid(b) {
		return nil, errors.New("invalid dotenv size or encoding")
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	var out []Entry
	line := 1
	for len(s) > 0 {
		a := nextAssignment(s, line)
		if a.why != "" {
			return nil, fmt.Errorf("unsupported literal assignment on line %d", a.at)
		}
		if a.ok {
			out = append(out, Entry{a.name, a.value})
		}
		s, line = a.rest, a.next
	}
	return out, CheckEntries(out)
}

// assignment is one step of the dotenv scanner: a blank line, a comment, an
// entry (ok) or a refusal (why, noticed on line at). After a refusal inside a
// quoted value the rest of the file cannot be read (fatal).
type assignment struct {
	ok          bool
	name, value string
	rest        string
	next        int // the line rest starts on (a comment leaves its newline in rest)
	at          int
	why         string
	fatal       bool
}

func nextAssignment(s string, line int) assignment {
	skip := func(at int, why string) assignment {
		// The refused line is dropped whole, so a checker can go on with the
		// next. Not when it holds a quote: the author may have meant a quoted
		// value that runs on, and the lines after it would then be value text
		// that must never be read (or named) as assignments.
		rest, this := "", s
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			rest, this = s[i:], s[:i]
		}
		return assignment{rest: rest, next: line, at: at, why: why, fatal: strings.ContainsAny(this, "'\"")}
	}
	if s[0] == '\n' {
		return assignment{rest: s[1:], next: line + 1}
	}
	end := strings.IndexByte(s, '\n')
	if end < 0 {
		end = len(s)
	}
	if s[0] == '#' {
		return assignment{rest: s[end:], next: line}
	}
	k, rest, ok := strings.Cut(s[:end], "=")
	if !ok {
		return skip(line, "not a NAME=value line")
	}
	// A refused name does not end the check: its value is read exactly as an
	// accepted one would be (a quoted value may span lines), dropped, and the
	// check goes on after it. Only the value's extent is used, never its text.
	refused := ""
	switch {
	case strings.HasPrefix(k, "export "):
		refused = "remove the word export: lines are NAME=value"
	case !nameRE.MatchString(k):
		refused = "a name is capital letters, digits and underscores (at most 64, starting with a letter)"
	}
	// A quote before the = is not where a value starts: where that line ends is not
	// known, so (as skip does for any refused line holding a quote) nothing more is read.
	if rest == "" || rest[0] != '\'' && rest[0] != '"' || refused != "" && strings.ContainsAny(k, "'\"") {
		if refused != "" {
			return skip(line, refused)
		}
		if strings.ContainsAny(rest, "\r\x00\"'`$\\#") || strings.TrimSpace(rest) != rest {
			return skip(line, "a bare value cannot hold quotes, backslash, $, backtick, # or surrounding space: put it in single quotes")
		}
		return assignment{ok: true, name: k, value: rest, rest: s[end:], next: line}
	}
	quote := rest[0]
	body := s[len(k)+2:]
	var sb strings.Builder
	i, start := 0, line
	// fail is a quoted value whose end cannot be found: nothing after it can be
	// read as an assignment. A refused name is the first thing said about it.
	fail := func(at int, why string) assignment {
		if refused != "" {
			return assignment{at: start, why: refused, fatal: true}
		}
		return assignment{at: at, why: why, fatal: true}
	}
	for {
		if i >= len(body) {
			return fail(start, "the quoted value that starts here is never closed")
		}
		c := body[i]
		i++
		if c == quote {
			break
		}
		if c == '\n' {
			line++
		}
		if c == '\\' && quote == '"' {
			if i >= len(body) {
				return fail(start, "the quoted value that starts here is never closed")
			}
			e := strings.IndexByte(`nrt\"`, body[i])
			if e < 0 {
				return fail(line, `a double-quoted value accepts only the escapes \n \r \t \\ \": use single quotes for literal text`)
			}
			c = "\n\r\t\\\""[e]
			i++
		}
		sb.WriteByte(c)
	}
	tail := body[i:]
	end = strings.IndexByte(tail, '\n')
	if end < 0 {
		end = len(tail)
	}
	trailing := strings.Trim(tail[:end], " \t") != ""
	if refused != "" {
		sb.Reset()
		return assignment{rest: tail[end:], next: line, at: start, why: refused, fatal: trailing && strings.ContainsAny(tail[:end], "'\"")}
	}
	if trailing {
		return assignment{rest: tail[end:], next: line, at: line, why: "text after the closing quote", fatal: strings.ContainsAny(tail[:end], "'\"")}
	}
	return assignment{ok: true, name: k, value: sb.String(), rest: tail[end:], next: line}
}

// Problem is one reason a file would not import. Line is 0 for the file as a
// whole. Neither field ever holds a value or any other text from the file.
type Problem struct {
	Line int
	Why  string
}

func (p Problem) String() string {
	if p.Line == 0 {
		return p.Why
	}
	return fmt.Sprintf("line %d: %s", p.Line, p.Why)
}

// CheckFile validates a dotenv file against the import rules (ParseFile) and
// reports every problem it can find instead of the first. names are the keys
// of the lines that would import, in file order. The file imports exactly
// when there are no problems. Nothing returned contains a value: a refused
// line is named by its number only, because what looks like its name may be
// part of a value.
func CheckFile(b []byte) (names []string, problems []Problem) {
	if len(b) > MaxBytes+4096 {
		return nil, []Problem{{0, fmt.Sprintf("the file is larger than an env set may be (%d bytes of names and values)", MaxBytes)}}
	}
	if !utf8.Valid(b) {
		return nil, []Problem{{0, "the file is not UTF-8 text"}}
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	seen := map[string]bool{}
	line, size := 1, 0
	for len(s) > 0 {
		a := nextAssignment(s, line)
		switch {
		case a.why != "":
			problems = append(problems, Problem{a.at, a.why})
			if a.fatal {
				problems = append(problems, Problem{0, fmt.Sprintf("nothing after line %d was checked", a.at)})
				return names, problems
			}
		case a.ok && seen[a.name]:
			problems = append(problems, Problem{line, "this name is already set on an earlier line"})
		case a.ok && (len(a.value) > 8192 || strings.ContainsRune(a.value, 0)):
			problems = append(problems, Problem{line, "the value is longer than 8192 bytes or holds a NUL byte"})
		case a.ok:
			seen[a.name] = true
			names = append(names, a.name)
			size += len(a.name) + len(a.value)
		}
		s, line = a.rest, a.next
	}
	if len(names) > 64 {
		problems = append(problems, Problem{0, "more than 64 keys"})
	}
	if size > MaxBytes {
		problems = append(problems, Problem{0, fmt.Sprintf("names and values together are larger than %d bytes", MaxBytes)})
	}
	return names, problems
}

// How `aqmas checkout --file` can write a value (docs/API.md "Checkout files"; decision
// 261201-234500-01). A file is read by programs that disagree about quotes, so the
// default is the bare subset that every reader takes alike, docker run --env-file
// included; --quote adds single-quoted values for readers that parse dotenv quotes.
// Everything else needs process delivery (aqmas run, or checkout-shell for Bash).
const (
	FileBare    = "bare"    // NAME=value
	FileQuote   = "quote"   // NAME='value', only with --quote
	FileProcess = "process" // no file: aqmas run or aqmas checkout-shell
)

// bareValue: letters, digits and _./:@%+,=- only (an empty value too).
func bareValue(v string) bool {
	for _, c := range v {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_./:@%+,=-", c)) {
			return false
		}
	}
	return true
}

// FileClass says how a checkout file can carry a value and, for FileProcess, why not, in a
// few words (never the value). Inside single quotes the readers tried (decision
// 261201-234500-01) disagree about a backslash (python-dotenv decodes a doubled one; a
// trailing one swallows the closing quote in Bun, python-dotenv and docker compose) and
// about $ (Bun and python-dotenv expand it even there); a single quote cannot be written
// inside single quotes at all; docker compose refuses a line break inside quotes, Node's
// and Ruby's dotenv turn a carriage return into a line break, and systemd refuses control
// characters.
func FileClass(v string) (class, why string) {
	if bareValue(v) {
		return FileBare, ""
	}
	for _, c := range v {
		switch {
		case c == '\n':
			return FileProcess, "a line break"
		case c == '\'':
			return FileProcess, "a single quote"
		case c == '\\':
			return FileProcess, "a backslash"
		case c == '$':
			return FileProcess, "a $"
		case c < 0x20 && c != '\t' || c == 0x7f:
			return FileProcess, "a carriage return or another control character"
		}
	}
	return FileQuote, ""
}

// FileDelivery is what `aqmas checkout --file` can do with a revision, by key name (never a
// value): Quote are written single-quoted, only with --quote; Process cannot be written to
// a file at all; Unknown were stored before the broker recorded this (0.15.0), so they are
// checked only after the owner approved. A name in none of them is written bare.
type FileDelivery struct {
	Quote   []string `json:"quote"`
	Process []string `json:"process"`
	Unknown []string `json:"unknown"`
}

// NewFileDelivery is an empty FileDelivery (every list present, as the JSON promises).
func NewFileDelivery() FileDelivery {
	return FileDelivery{Quote: []string{}, Process: []string{}, Unknown: []string{}}
}

// Add files one name under a class ("" is unknown); the lists stay sorted.
func (d *FileDelivery) Add(name, class string) {
	add := func(l *[]string) {
		if *l == nil {
			*l = []string{}
		}
		if i, found := slices.BinarySearch(*l, name); !found {
			*l = slices.Insert(*l, i, name)
		}
	}
	switch class {
	case FileBare:
	case FileQuote:
		add(&d.Quote)
	case FileProcess:
		add(&d.Process)
	default:
		add(&d.Unknown)
	}
}

// Without leaves out names that are not delivered (withheld).
func (d FileDelivery) Without(names []string) FileDelivery {
	keep := func(l []string) []string {
		return slices.DeleteFunc(slices.Clone(l), func(n string) bool { return slices.Contains(names, n) })
	}
	out := FileDelivery{Quote: keep(d.Quote), Process: keep(d.Process), Unknown: keep(d.Unknown)}
	for _, l := range []*[]string{&out.Quote, &out.Process, &out.Unknown} {
		if *l == nil {
			*l = []string{}
		}
	}
	return out
}

// QuoteReaders names who reads the --quote form, and who does not.
const QuoteReaders = "Node, Ruby and Python dotenv, Bun, docker compose env_file and systemd EnvironmentFile read it; docker run --env-file does not (it keeps the quotes as part of the value)"

// Refusal is why `aqmas checkout --file` (with --quote or not) cannot deliver the revision,
// or nil. Unknown names do not refuse: they are checked after collection, as before 0.15.0.
func (d FileDelivery) Refusal(quote bool) error {
	if len(d.Process) > 0 {
		return &FileRefusal{Process: true, Names: d.Process}
	}
	if len(d.Quote) > 0 && !quote {
		return &FileRefusal{Names: d.Quote}
	}
	return nil
}

// FileRefusal is a checkout file refused before anything is asked: Process (no file can
// carry the values) or, if not, values that need --quote.
type FileRefusal struct {
	Process bool
	Names   []string
	// Broker: the broker refused the request, so the CLI may be older than --quote; the
	// message then says to upgrade first. The CLI's own refusal (it has --quote) does not.
	Broker bool
}

func (e *FileRefusal) Error() string {
	if e.Process {
		return fmt.Sprintf("checkout --file cannot deliver %s: no .env file carries the value the same way to every program that reads it (it holds a line break, a single quote, a backslash, a $ or a control character); aqmas run can (or aqmas checkout-shell, for Bash)", strings.Join(e.Names, ", "))
	}
	upgrade := ""
	if e.Broker {
		upgrade = " (aqmas 0.15.0 or later: upgrade an older aqmas on this host first)"
	}
	return fmt.Sprintf("checkout --file writes %s only single-quoted (NAME='value'): add --quote%s if the program reading the file parses dotenv quotes (%s), or use aqmas run", strings.Join(e.Names, ", "), upgrade, QuoteReaders)
}

// FileNote is one importable line's file class (FileClass), by name. Never a value.
type FileNote struct {
	Name, Class, Why string
}

// FileNotes runs the import scanner (ParseFile) and classifies each value that would import,
// in file order: what `aqmas set check` tells about `aqmas checkout --file`.
func FileNotes(b []byte) []FileNote {
	if len(b) > MaxBytes+4096 || !utf8.Valid(b) {
		return nil
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	var out []FileNote
	line := 1
	for len(s) > 0 {
		a := nextAssignment(s, line)
		if a.why != "" && a.fatal {
			break
		}
		if a.ok {
			c, why := FileClass(a.value)
			out = append(out, FileNote{a.name, c, why})
		}
		s, line = a.rest, a.next
	}
	return out
}

// FileBytes renders a checkout file: bare values as NAME=value and, with quote, the
// FileQuote ones as NAME='value'. Anything else is refused (FileRefusal): only a revision
// whose classes the broker did not record reaches this point with such a value.
// ParseFile reads every file it writes back to the same entries.
func FileBytes(e []Entry, quote bool) ([]byte, error) {
	if err := Validate(e); err != nil {
		return nil, err
	}
	d := NewFileDelivery()
	for _, x := range e {
		c, _ := FileClass(x.Value)
		d.Add(x.Name, c)
	}
	if err := d.Refusal(quote); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, x := range e {
		if c, _ := FileClass(x.Value); c == FileQuote {
			fmt.Fprintf(&b, "%s='%s'\n", x.Name, x.Value)
		} else {
			fmt.Fprintf(&b, "%s=%s\n", x.Name, x.Value)
		}
	}
	return b.Bytes(), nil
}

// MaxGroupSets is the most env sets one multi-set request may release; MaxSelectors the
// most paths and globs it may name, MaxRegex the longest regular expression.
const (
	MaxGroupSets = 16
	MaxSelectors = 16
	MaxRegex     = 256
)

// Selectors name the env sets of one organisation a multi-set request asks for
// (docs/API.md "Multi-set env releases"): exact paths, globs (`*` and `?` within one
// path segment; the organisation segment is literal) and at most one regular expression
// (RE2, matched against the whole path; it must start with the literal "ORG/").
type Selectors struct {
	Paths []string `json:"paths"`
	Globs []string `json:"globs"`
	Regex string   `json:"regex"`
}

// GroupRequest is the body of POST /v2/env/groups.
type GroupRequest struct {
	Selectors
	Mode      string `json:"mode"`
	Reason    string `json:"reason"`
	TTL       int    `json:"ttl_seconds"`
	NameRules int    `json:"name_rules"`
	// FileQuote: checkout --quote (FileDelivery's quoted values may be written).
	FileQuote bool `json:"file_quote"`
}

// Group is a multi-set release request: what the host asked for and, for the owner, the
// sets it matched when it was made. The host sees Members only when the organisation lets
// hosts list (Listed); otherwise it learns what matched only from the owner's decision,
// when Releases names the sets approved (one release each, collected one by one). The
// field order is the signed order (Releases is empty in what is signed).
type Group struct {
	ID         string    `json:"id"`
	Ref        string    `json:"ref"`
	Org        string    `json:"org"`
	Host       string    `json:"host"`
	Enrollment string    `json:"enrollment"`
	Peer       string    `json:"address"`
	Selectors  Selectors `json:"selectors"`
	Mode       string    `json:"mode"`
	Reason     string    `json:"reason"`
	TTL        int       `json:"ttl_seconds"`
	Members    []Binding `json:"members"`
	// Over: more than MaxGroupSets sets matched; none is listed and nothing can be approved.
	Over bool `json:"over_limit"`
	// Clash: key names two or more members hold (run puts every set into one environment).
	Clash []string `json:"clash"`
	// Undeliverable: matches a file checkout cannot carry (FileDelivery), left out of Members.
	Undeliverable []string  `json:"undeliverable"`
	Listed        bool      `json:"listed"`
	Status        string    `json:"status"`
	Created       int64     `json:"created_at"`
	Deadline      int64     `json:"deadline"`
	Releases      []Release `json:"releases"`
}

// Valid checks the selectors' syntax and returns the one organisation they name.
func (s Selectors) Valid() (string, error) {
	if len(s.Paths)+len(s.Globs) > MaxSelectors || len(s.Paths)+len(s.Globs) == 0 && s.Regex == "" {
		return "", fmt.Errorf("name 1 to %d paths or globs, or a regex", MaxSelectors)
	}
	org := ""
	same := func(o string) error {
		if org != "" && o != org {
			return errors.New("one request releases sets of one organisation: every path, glob and the regex must name the same organisation literally")
		}
		org = o
		return nil
	}
	for _, p := range s.Paths {
		if !ValidPath(p) {
			return "", fmt.Errorf("not an org/service/set path: %q", p)
		}
		if err := same(strings.SplitN(p, "/", 2)[0]); err != nil {
			return "", err
		}
	}
	for _, g := range s.Globs {
		seg := strings.Split(g, "/")
		if len(seg) != 3 || !slug.MatchString(seg[0]) || !globSeg.MatchString(seg[1]) || !globSeg.MatchString(seg[2]) {
			return "", fmt.Errorf("a glob is ORG/SERVICE/SET with * and ? only in the service and set (the organisation is literal): %q", g)
		}
		if err := same(seg[0]); err != nil {
			return "", err
		}
	}
	if s.Regex != "" {
		re, err := s.Compile()
		if err != nil {
			return "", err
		}
		prefix, _ := re.LiteralPrefix()
		o, _, ok := strings.Cut(prefix, "/")
		if !ok || !slug.MatchString(o) {
			return "", errors.New("the regex must start with the literal organisation and a slash, e.g. ^acme/web/.*-credentials$")
		}
		if err := same(o); err != nil {
			return "", err
		}
	}
	return org, nil
}

var globSeg = regexp.MustCompile(`^[a-z0-9*?][a-z0-9*?-]{0,62}$`)

// Compile is the regex anchored at both ends (it matches whole paths only).
func (s Selectors) Compile() (*regexp.Regexp, error) {
	if len(s.Regex) > MaxRegex || !utf8.ValidString(s.Regex) {
		return nil, fmt.Errorf("the regex is longer than %d bytes", MaxRegex)
	}
	re, err := regexp.Compile(`^(?:` + strings.TrimSuffix(strings.TrimPrefix(s.Regex, "^"), "$") + `)$`)
	if err != nil {
		return nil, errors.New("not a valid (RE2) regular expression")
	}
	return re, nil
}

// Match reports whether a path is named by the selectors (which Valid accepted).
func (s Selectors) Match(path string) bool {
	if slices.Contains(s.Paths, path) {
		return true
	}
	for _, g := range s.Globs {
		if ok, _ := pathMatch(g, path); ok {
			return true
		}
	}
	if s.Regex != "" {
		if re, err := s.Compile(); err == nil && re.MatchString(path) {
			return true
		}
	}
	return false
}

// pathMatch matches a glob segment by segment: * and ? never cross a slash.
func pathMatch(glob, path string) (bool, error) {
	g, p := strings.Split(glob, "/"), strings.Split(path, "/")
	if len(g) != len(p) {
		return false, nil
	}
	for i := range g {
		ok, err := filepathMatch(g[i], p[i])
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// filepathMatch is path.Match for one segment (no character classes: the glob rule
// allows only letters, digits, hyphens, * and ?).
func filepathMatch(pattern, name string) (bool, error) {
	if pattern == "" {
		return name == "", nil
	}
	switch pattern[0] {
	case '*':
		for i := 0; i <= len(name); i++ {
			if ok, _ := filepathMatch(pattern[1:], name[i:]); ok {
				return true, nil
			}
		}
		return false, nil
	case '?':
		if name == "" {
			return false, nil
		}
		return filepathMatch(pattern[1:], name[1:])
	}
	if name == "" || name[0] != pattern[0] {
		return false, nil
	}
	return filepathMatch(pattern[1:], name[1:])
}

// Clashes are the key names held by more than one of the bindings, sorted.
func Clashes(members []Binding) []string {
	seen := map[string]int{}
	for _, b := range members {
		for _, n := range b.Names {
			seen[n]++
		}
	}
	out := []string{}
	for n, c := range seen {
		if c > 1 {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

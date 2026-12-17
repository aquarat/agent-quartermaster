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
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"unicode"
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

// Entry is one key of a set. A file entry (File set, files.go) carries exact bytes in Value
// and travels as {"name","file","data"} with the bytes in base64; a text entry as
// {"name","value"}.
type Entry struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// File (0.19.0) is the file name of a file entry; "" for a text value.
	File string `json:"file,omitempty"`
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
	ID        string `json:"id"`
	Grant     string `json:"grant_id"`
	Mode      string `json:"mode"`
	Peer      string `json:"address"`
	Reason    string `json:"reason"`
	TTL       int    `json:"ttl_seconds"`
	Deadline  int64  `json:"deadline"`
	Until     int64  `json:"not_after"`
	Status    string `json:"status"`
	OwnerNote string `json:"owner_note,omitempty"` // the owner's reason for refusing, if they gave one
	Consumed  bool   `json:"consumed"`
	// Only (0.19.0) names the keys this release delivers, sorted; absent: every key.
	// Files are the delivered keys that are files (delivered as files only). Both are
	// absent when not used, so an ordinary release signs the text it always did.
	Only  []string `json:"only,omitempty"`
	Files []string `json:"files,omitempty"`
}

// Delivers is the names this release delivers (before blocked names are withheld).
func (r Release) Delivers() []string { return Released(r.Names, r.Only) }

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
	OwnerNote  string `json:"owner_note,omitempty"` // the owner's reason for refusing, if they gave one
	Created    int64  `json:"created_at"`
	Expires    int64  `json:"expires_at"`
	Result     int    `json:"result_revision"`
	// Dropped and Renamed (0.13.0) say what the owner changed when committing: names
	// not stored, and names stored under another name. Absent while pending (so the
	// record the owner signs is the one 0.11 defined) and when nothing was changed.
	Dropped []string `json:"dropped,omitempty"`
	Renamed []Rename `json:"renamed,omitempty"`
	// Files (0.19.0) are the proposed keys that are files (absent when none).
	Files []string `json:"files,omitempty"`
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
	// Only (0.19.0) is the release's only list: the rule then covers requests for some
	// of those keys only.
	Only []string `json:"only,omitempty"`
}

// StandingCapDefault is a set's "longest don't-ask-again" until the owner
// changes it; StandingCapMax is the most any broker lets the owner allow ([ttl]
// rule_max_hours at its highest, 720 hours): the broker checks the configured ceiling.
// StandingCapStored is the most the table set_standing holds (its CHECK, which 0.23.0 and
// 0.24.0 rely on); a longer limit is kept in set_standing_long, with set_standing at this value.
const (
	StandingCapDefault = 3600
	StandingCapMax     = 720 * 3600
	StandingCapStored  = 86400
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
// KiB together; file entries (files.go) of 1 byte to 64 KiB under distinct file names; 256
// KiB in all. A blocked name passes: it reaches the owner's card, which must drop or
// rename it (Resolve), and a stored one is withheld from delivery.
func CheckEntries(entries []Entry) error {
	if len(entries) > 64 {
		return errors.New("too many keys")
	}
	seen, files := map[string]bool{}, map[string]bool{}
	size, total := 0, 0
	for _, e := range entries {
		if !ValidName(e.Name) || seen[e.Name] {
			return errors.New("unsupported or duplicate environment name")
		}
		if e.File != "" {
			if !ValidFileName(e.File) || files[e.File] {
				return fmt.Errorf("unsupported or duplicate file name for %s", e.Name)
			}
			if len(e.Value) == 0 || len(e.Value) > MaxFileBytes {
				return fmt.Errorf("the file %s must hold 1 byte to %d KiB", e.Name, MaxFileBytes>>10)
			}
			files[e.File] = true
			total += len(e.Name) + len(e.File) + len(e.Value)
			seen[e.Name] = true
			continue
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
	if size+total > MaxSetBytes {
		return fmt.Errorf("the set would hold more than %d KiB", MaxSetBytes>>10)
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
		if x.File != "" {
			// A text value never holds NUL, so this field cannot be read as one
			// (decision 261208-130000-01): every text-only commitment is unchanged.
			add([]byte(fileMarker))
			add([]byte(x.File))
		}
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
	m := map[string]Entry{}
	if e.Op != "import" {
		for _, x := range old {
			m[x.Name] = x
		}
	}
	for _, x := range e.Entries {
		if e.Op == "unset" {
			delete(m, x.Name)
		} else {
			m[x.Name] = x
		}
	}
	for _, n := range e.Remove {
		delete(m, n)
	}
	out := make([]Entry, 0, len(m))
	for _, v := range m {
		out = append(out, v)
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
			out = append(out, Entry{Name: a.name, Value: a.value})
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
	OwnerNote     string    `json:"owner_note,omitempty"` // the owner's reason for refusing, if they gave one
	Created       int64     `json:"created_at"`
	Deadline      int64     `json:"deadline"`
	Releases      []Release `json:"releases"`
}

// MaxGlobStars is the most `*` one glob segment may hold (after runs collapse to one), and
// MaxRegexProg the most instructions the compiled regex may have: matching stays cheap and
// linear, whatever a host sends.
const (
	MaxGlobStars = 4
	MaxRegexProg = 2000
)

// Matcher is selectors checked and compiled once (Selectors.Matcher), before a broker opens
// any transaction; Match is then cheap and linear in the path.
type Matcher struct {
	Org   string
	paths []string
	globs [][]string // ORG, SERVICE, SET; runs of * collapsed
	re    *regexp.Regexp
}

// Valid checks the selectors' syntax and returns the one organisation they name.
func (s Selectors) Valid() (string, error) {
	m, err := s.Matcher()
	if err != nil {
		return "", err
	}
	return m.Org, nil
}

// Matcher checks the selectors and compiles them: every path, glob and the regex must name
// the same organisation literally.
func (s Selectors) Matcher() (*Matcher, error) {
	if len(s.Paths)+len(s.Globs) > MaxSelectors || len(s.Paths)+len(s.Globs) == 0 && s.Regex == "" {
		return nil, fmt.Errorf("name 1 to %d paths or globs, or a regex", MaxSelectors)
	}
	m := &Matcher{}
	same := func(o string) error {
		if m.Org != "" && o != m.Org {
			return errors.New("one request releases sets of one organisation: every path, glob and the regex must name the same organisation literally")
		}
		m.Org = o
		return nil
	}
	for _, p := range s.Paths {
		if !ValidPath(p) {
			return nil, fmt.Errorf("not an org/service/set path: %q", p)
		}
		if err := same(strings.SplitN(p, "/", 2)[0]); err != nil {
			return nil, err
		}
		m.paths = append(m.paths, p)
	}
	for _, g := range s.Globs {
		seg := strings.Split(g, "/")
		if len(seg) != 3 || !slug.MatchString(seg[0]) || !globSeg.MatchString(seg[1]) || !globSeg.MatchString(seg[2]) {
			return nil, fmt.Errorf("a glob is ORG/SERVICE/SET with * and ? only in the service and set (the organisation is literal): %q", g)
		}
		for i := 1; i < 3; i++ {
			for strings.Contains(seg[i], "**") {
				seg[i] = strings.ReplaceAll(seg[i], "**", "*")
			}
			if strings.Count(seg[i], "*") > MaxGlobStars {
				return nil, fmt.Errorf("a glob segment takes at most %d *: %q", MaxGlobStars, g)
			}
		}
		if err := same(seg[0]); err != nil {
			return nil, err
		}
		m.globs = append(m.globs, seg)
	}
	if s.Regex != "" {
		org, re, err := compileRegex(s.Regex)
		if err != nil {
			return nil, err
		}
		if err := same(org); err != nil {
			return nil, err
		}
		m.re = re
	}
	return m, nil
}

// compileRegex takes the host's regex (an optional ^, then the literal organisation and a
// slash, then REST). REST is parsed on its own and the expression is built as a tree:
// begin-text, the literal "ORG/", REST, end-text. Nothing in REST can close a group or add an
// alternative around the organisation (no text is spliced), so it matches whole paths of that
// organisation only; its program is bounded.
func compileRegex(src string) (string, *regexp.Regexp, error) {
	if len(src) > MaxRegex || !utf8.ValidString(src) {
		return "", nil, fmt.Errorf("the regex is longer than %d bytes", MaxRegex)
	}
	for _, r := range src {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x061c {
			return "", nil, errors.New("the regex holds a control or direction character")
		}
	}
	org, rest, ok := strings.Cut(strings.TrimPrefix(src, "^"), "/")
	if !ok || !slug.MatchString(org) {
		return "", nil, errors.New("the regex must start with the literal organisation and a slash, e.g. ^acme/web/.*-credentials$")
	}
	parsed, err := syntax.Parse(rest, syntax.Perl)
	if err != nil {
		return "", nil, errors.New("not a valid (RE2) regular expression")
	}
	tree := &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{
		{Op: syntax.OpBeginText},
		{Op: syntax.OpLiteral, Rune: []rune(org + "/")},
		parsed,
		{Op: syntax.OpEndText},
	}}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil || len(prog.Inst) > MaxRegexProg {
		return "", nil, errors.New("the regex is too complex: name the sets more simply")
	}
	re, err := regexp.Compile(tree.String())
	if err != nil {
		return "", nil, errors.New("not a valid (RE2) regular expression")
	}
	return org, re, nil
}

// Match reports whether a path is named by the selectors.
func (m *Matcher) Match(path string) bool {
	if slices.Contains(m.paths, path) {
		return true
	}
	p := strings.Split(path, "/")
	if len(p) == 3 {
		for _, g := range m.globs {
			if g[0] == p[0] && segMatch(g[1], p[1]) && segMatch(g[2], p[2]) {
				return true
			}
		}
	}
	return m.re != nil && m.re.MatchString(path)
}

// Match reports whether a path is named by the selectors (compiled for this one call: a
// broker compiles once with Matcher).
func (s Selectors) Match(path string) bool {
	m, err := s.Matcher()
	return err == nil && m.Match(path)
}

// segMatch matches one glob segment (letters, digits, hyphens, * and ?) against one path
// segment: iterative, with the last * as the only backtracking point, so it is linear in
// practice and at worst len(pattern)×len(name), never exponential.
func segMatch(pattern, name string) bool {
	pi, ni, star, mark := 0, 0, -1, 0
	for ni < len(name) {
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == name[ni]):
			pi++
			ni++
		case pi < len(pattern) && pattern[pi] == '*':
			star, mark = pi, ni
			pi++
		case star >= 0:
			pi, mark = star+1, mark+1
			ni = mark
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

var globSeg = regexp.MustCompile(`^[a-z0-9*?][a-z0-9*?-]{0,62}$`)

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

package client

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

func (e *Env) envBinding(ctx context.Context, c *APIClient, path string) (envset.Binding, error) {
	b, _, err := e.envSet(ctx, c, path)
	return b, err
}

// envSet is envBinding and what `aqmas checkout --file` can do with the revision (nil from
// a broker before 0.15.0, which does not say).
func (e *Env) envSet(ctx context.Context, c *APIClient, path string) (envset.Binding, *envset.FileDelivery, error) {
	v, err := e.envSetInfo(ctx, c, path)
	return v.Binding, v.FileDelivery, err
}

// setInfo is GET /v2/env/set: the binding, what a checkout file can carry (0.15.0) and which
// keys are files (0.19.0; none from an older broker, which stores no files).
type setInfo struct {
	envset.Binding
	FileDelivery *envset.FileDelivery `json:"file_delivery"`
	Files        []string             `json:"files"`
}

func (e *Env) envSetInfo(ctx context.Context, c *APIClient, path string) (setInfo, error) {
	var v setInfo
	if !envset.ValidPath(path) {
		return v, &UsageError{Msg: "expected an exact org/service/set path"}
	}
	err := c.do(ctx, "GET", "/v2/env/set?path="+url.QueryEscape(path), nil, &v)
	b := v.Binding
	if err == nil && (b.Path != path || b.Org == "" || b.Service == "" || b.Set == "" || b.Enrollment == "" || b.Revision < 0) {
		err = errors.New("unexpected env binding")
	}
	// The broker's file list names keys of this set only: anything else is ignored.
	v.Files = slices.DeleteFunc(v.Files, func(n string) bool { return !slices.Contains(b.Names, n) })
	return v, err
}
func bounded(in io.Reader, max int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(in, int64(max)+1))
	if err != nil || len(b) > max {
		clear(b)
		return nil, errors.New("input unreadable or too large")
	}
	return b, nil
}

// SetOptions is one `aqmas set import|put|unset`.
type SetOptions struct {
	Op, Path, Key, From string
	Why                 string
	// Create asks for a set (and service) that does not exist yet; Title is the
	// new set's title (default: its name).
	Create bool
	Title  string
	// File (set put --from-file, 0.19.0) stores a file.
	File *FileSource
}

// readEdit reads what the edit stores, before anything is sent: an import's
// file (checked as `aqmas set check` does; every problem is printed, by line
// number only), a put's value from the hidden prompt or stdin, an unset's name.
// FileSource is `aqmas set put PATH KEY --from-file FILE [--file-name NAME]` (0.19.0): the
// key stores the file's exact bytes under a file name (default: FILE's base name).
type FileSource struct{ Path, Name string }

func (e *Env) readEdit(op, key, from string, file *FileSource) (envset.Edit, error) {
	edit := envset.Edit{Op: op, Salt: make([]byte, 32)}
	if _, err := rand.Read(edit.Salt); err != nil {
		return edit, err
	}
	switch op {
	case "import":
		raw, err := readImport(from)
		if err != nil {
			return edit, err
		}
		defer clear(raw)
		if _, problems := envset.CheckFile(raw); len(problems) > 0 {
			for _, p := range problems {
				e.logf("%s: %s", from, p)
			}
			return edit, fmt.Errorf("%s would not import (%d problem(s) above); nothing was sent", from, len(problems))
		}
		if edit.Entries, err = envset.ParseFile(raw); err != nil {
			return edit, err
		}
	case "put", "unset":
		if !envset.ValidName(key) {
			return edit, &UsageError{Msg: "not an environment name: " + sanitize(key) + " (capital letters, digits and underscores, at most 64, starting with a letter)"}
		}
		if op == "unset" {
			edit.Entries = []envset.Entry{{Name: key}}
			break
		}
		if file != nil {
			name := cmp.Or(file.Name, filepath.Base(file.Path))
			if !envset.ValidFileName(name) {
				return edit, &UsageError{Msg: "not a file name aqmas stores: " + sanitize(name) + " (letters, digits, . _ and -, at most 128, not starting with . or -): give --file-name NAME"}
			}
			raw, err := readFileEntry(file.Path)
			if err != nil {
				return edit, err
			}
			edit.Entries = []envset.Entry{{Name: key, Value: string(raw), File: name}}
			clear(raw)
			if err = envset.CheckEntries(edit.Entries); err != nil {
				return edit, err
			}
			break
		}
		var raw []byte
		var err error
		if e.StdinIsTTY {
			fmt.Fprintf(e.Stderr, "Value for %s (hidden): ", key)
			raw, err = term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(e.Stderr)
		} else {
			raw, err = bounded(e.Stdin, 8192)
		}
		defer clear(raw)
		if err != nil {
			return edit, errors.New("could not read value")
		}
		edit.Entries = []envset.Entry{{Name: key, Value: string(raw)}}
		if err = envset.CheckEntries(edit.Entries); err != nil {
			return edit, errors.New("the value is not valid UTF-8 text without NUL bytes, or is longer than 8192 bytes")
		}
	default:
		return edit, errors.New("unknown edit operation")
	}
	return edit, nil
}

// readFileEntry reads a file to store (set put --from-file): a trusted, owned regular file
// of 1 byte to envset.MaxFileBytes, any bytes.
func readFileEntry(from string) ([]byte, error) {
	f, err := openImport(from)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := bounded(f, envset.MaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%s is unreadable or larger than %d KiB", sanitize(from), envset.MaxFileBytes>>10)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", sanitize(from))
	}
	return b, nil
}

func readImport(from string) ([]byte, error) {
	f, err := openImport(from)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return bounded(f, envset.MaxBytes+4096)
}

// SetEdit is the owner-device ticket flow: the edit is uploaded against a
// one-use ticket from the Vault and committed there. ticketFD < 0 reads the
// ticket at a hidden prompt.
func (e *Env) SetEdit(ctx context.Context, op, path, key, from string, ticketFD int, file *FileSource) error {
	if !envset.ValidPath(path) {
		return &UsageError{Msg: "expected an exact org/service/set path"}
	}
	edit, err := e.readEdit(op, key, from, file)
	defer wipe(edit.Entries)
	if err != nil {
		return err
	}
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	b, err := e.envBinding(ctx, c, path)
	if err != nil {
		return err
	}
	if b.Class != "owner-device" {
		return errors.New("an upload ticket needs an admitted owner-device enrollment; without --ticket the edit is proposed to the owner instead")
	}
	var ticket []byte
	if ticketFD >= 0 {
		f := os.NewFile(uintptr(ticketFD), "upload-ticket")
		if f == nil {
			return errors.New("invalid ticket descriptor")
		}
		ticket, err = bounded(f, 128)
	} else {
		f, e2 := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if e2 != nil {
			return errors.New("use a terminal or --ticket-fd for the Admin upload ticket")
		}
		defer f.Close()
		fmt.Fprint(e.Stderr, "Admin upload ticket (hidden): ")
		ticket, err = term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(e.Stderr)
	}
	defer clear(ticket)
	if err != nil {
		return errors.New("could not read ticket")
	}
	digest, err := edit.Commit(b)
	if err != nil {
		return err
	}
	changes, err := edit.Changes(b.Names)
	if err != nil {
		return err
	}
	var draft envset.Draft
	err = c.do(ctx, "POST", "/v2/env/upload", envset.Upload{Ticket: strings.TrimSpace(string(ticket)), Edit: edit, Commitment: digest}, &draft)
	if err != nil {
		return olderBroker(scopeError(err, path), edit)
	}
	if !reflect.DeepEqual(b, draft.Binding) || digest != draft.Commitment || draft.Operation != op || draft.Changes != changes {
		return errors.New("draft differs from submitted edit")
	}
	e.blockedNotice(op, edit)
	if op != "unset" {
		quote, process := fileNotes(edit.Entries)
		e.fileNotice("", quote, process)
	}
	e.logf("staged %s revision %d · Ref %s · %s · compare commitment %s before signing in Admin", path, b.Revision, RefCode(draft.ID), changes, digest)
	return nil
}

// blockedNotice says which names the edit sends that are blocked: the owner must drop
// them or store them under another name on the card before the commit can be signed.
func (e *Env) blockedNotice(op string, edit envset.Edit) {
	if op == "unset" {
		return
	}
	var list []string
	for _, n := range envset.Blocked(envset.Names(edit.Entries)) {
		list = append(list, n+" ("+envset.BlockReason(n)+")")
	}
	if len(list) > 0 {
		e.logf("%d name(s) are blocked: aqmas never delivers a value under them, so the owner must drop each one or rename it on the card before committing: %s", len(list), strings.Join(list, "; "))
	}
}

// fileNotes says what `aqmas checkout --file` will be able to do with the values an edit
// sends, by name: written single-quoted only with --quote, or not at all (process delivery
// only). The reason is a few words about the characters, never the value.
func fileNotes(entries []envset.Entry) (quote []string, process []string) {
	for _, x := range entries {
		if x.IsFile() {
			continue // a file entry is delivered as a file, never written into a .env
		}
		switch c, why := envset.FileClass(x.Value); c {
		case envset.FileQuote:
			quote = append(quote, x.Name)
		case envset.FileProcess:
			process = append(process, x.Name+" ("+why+")")
		}
	}
	return quote, process
}

// fileNotice logs fileNotes: nothing is wrong with such a value, but an agent that wants a
// checkout file should know before the owner is asked.
func (e *Env) fileNotice(what string, quote, process []string) {
	if len(process) > 0 {
		e.logf("%s%d value(s) need process delivery: aqmas checkout --file cannot write them (aqmas run can, or aqmas checkout-shell for Bash): %s", what, len(process), strings.Join(process, "; "))
	}
	if len(quote) > 0 {
		e.logf("%s%d value(s) are written to a checkout file only single-quoted, with aqmas checkout --file --quote (%s): %s", what, len(quote), envset.QuoteReaders, strings.Join(quote, ", "))
	}
}

// reviewWords says what the owner changed when committing: names dropped and renamed.
func reviewWords(p envset.Proposal) string {
	var parts []string
	if len(p.Dropped) > 0 {
		parts = append(parts, "dropped (not stored): "+strings.Join(p.Dropped, ", "))
	}
	if len(p.Renamed) > 0 {
		var r []string
		for _, x := range p.Renamed {
			r = append(r, x.From+" -> "+x.To)
		}
		parts = append(parts, "renamed (use the new names): "+strings.Join(r, ", "))
	}
	return strings.Join(parts, "; ")
}

// olderBroker explains a 400 from a broker that predates 0.13.0's name rules: it refuses
// every name outside the 0.12 rule as an invalid edit.
func olderBroker(err error, edit envset.Edit) error {
	var ae *APIError
	if !errors.As(err, &ae) || ae.HTTPStatus != 400 {
		return err
	}
	var newer []string
	for _, x := range edit.Entries {
		if !envset.LegacyName(x.Name) {
			newer = append(newer, x.Name)
		}
	}
	if len(newer) == 0 {
		return err
	}
	return fmt.Errorf("%w (if the bastion runs aqmas before 0.13.0, it refuses these names, which this CLI accepts: %s; upgrade the bastion, or leave them out)", err, strings.Join(newer, ", "))
}

func wipe(entries []envset.Entry) {
	for i := range entries {
		entries[i].Value = ""
	}
}

// changeWords renders a proposal's changes ("A:add,B:replace") for a person:
// names only.
func changeWords(changes string) string {
	by := map[string][]string{}
	for _, c := range strings.Split(changes, ",") {
		if name, kind, ok := strings.Cut(c, ":"); ok {
			by[kind] = append(by[kind], name)
		}
	}
	var out []string
	for _, kind := range []string{"add", "replace", "remove"} {
		if len(by[kind]) > 0 {
			out = append(out, kind+" "+strings.Join(by[kind], ", "))
		}
	}
	return strings.Join(out, "; ")
}

func newHexID() (string, error) {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}

var setTitleRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$`)

// SetPropose asks the owner to store values (docs/API.md "Env proposals"):
// the edit is sealed by the broker on arrival and waits for the owner's tap.
// It prints the Ref, the commitment and the key changes, then blocks until
// the owner commits or discards, the proposal expires or is superseded, or
// ctx ends (the proposal is then withdrawn). It returns the final proposal.
func (e *Env) SetPropose(ctx context.Context, o SetOptions) (envset.Proposal, error) {
	var none envset.Proposal
	why := strings.TrimSpace(o.Why)
	if why == "" {
		return none, &UsageError{Msg: "--why \"...\" is required: say what the values are for (the owner sees it on the card)"}
	}
	why, err := e.checkWhy(why)
	if err != nil {
		return none, err
	}
	if !envset.ValidPath(o.Path) {
		return none, &UsageError{Msg: "expected an exact org/service/set path"}
	}
	if o.Title != "" && (!o.Create || !setTitleRE.MatchString(o.Title) || strings.TrimSpace(o.Title) != o.Title) {
		return none, &UsageError{Msg: "--title goes with --create and is 1 to 64 letters, digits, spaces, dots, underscores and hyphens"}
	}
	if o.Create && o.Op == "unset" {
		return none, &UsageError{Msg: "--create goes with set import or set put"}
	}
	// The file or value is read and checked before anything is sent.
	edit, err := e.readEdit(o.Op, o.Key, o.From, o.File)
	defer wipe(edit.Entries)
	if err != nil {
		return none, err
	}
	if o.Op == "put" && edit.Entries[0].Value == "" {
		return none, errors.New("the value is empty: was stdin empty? (nothing was sent; to remove a key use aqmas set unset)")
	}
	_, c, err := e.authedClient()
	if err != nil {
		return none, err
	}
	var b envset.Binding
	q := "/v2/env/set?path=" + url.QueryEscape(o.Path)
	if o.Create {
		q += "&create=1"
	}
	if err = c.do(ctx, "GET", q, nil, &b); err != nil {
		var ae *APIError
		if !o.Create && errors.As(err, &ae) && ae.Code == "not_found" {
			return none, fmt.Errorf("%w (no set %s for this host; to propose creating it add --create)", err, o.Path)
		}
		if o.Create {
			return none, notFoundHint(err, o.Path)
		}
		return none, err
	}
	if b.Path != o.Path || b.Org == "" || b.Enrollment == "" || b.Revision < 0 || b.Names == nil || (b.Set == "" || b.Service == "") && !o.Create {
		return none, errors.New("unexpected env binding")
	}
	req := envset.ProposalRequest{Path: o.Path, Reason: why, Edit: edit}
	if b.Set == "" {
		// A new set: this host chooses the IDs, so that the commitment the
		// owner compares covers them.
		req.Create = &envset.ProposalCreate{Title: o.Title}
		if req.Create.SetID, err = newHexID(); err != nil {
			return none, err
		}
		if b.Service == "" {
			if req.Create.ServiceID, err = newHexID(); err != nil {
				return none, err
			}
			b.Service = req.Create.ServiceID
		}
		b.Set = req.Create.SetID
	} else if o.Create {
		e.logf("%s exists: proposing the edit to it (nothing is created)", o.Path)
	}
	if req.Commitment, err = edit.Commit(b); err != nil {
		return none, err
	}
	changes, err := edit.Changes(b.Names)
	if err != nil {
		return none, fmt.Errorf("%s has no key %s to unset", o.Path, o.Key)
	}
	if changes == "" {
		return none, errors.New("the edit changes nothing")
	}
	e.blockedNotice(o.Op, edit)
	if o.Op != "unset" {
		quote, process := fileNotes(edit.Entries)
		e.fileNotice("", quote, process)
	}
	var p envset.Proposal
	if err = c.do(ctx, "POST", "/v2/env/proposals", req, &p); err != nil {
		if o.Create {
			err = notFoundHint(err, o.Path)
		}
		err = scopeError(err, o.Path)
		return none, olderBroker(err, edit)
	}
	// From here the broker holds a proposal the owner can commit: every way out
	// either withdraws it or says plainly that it may still be committed.
	id := p.ID
	if !safeID(id) {
		return none, errors.New("the broker answered without a usable proposal ID; if a card appears on the approval page for " + o.Path + ", discard it")
	}
	refCode := RefCode(id)
	e.logf("proposal Ref %s", refCode)
	until := time.UnixMilli(p.Expires)
	if p.Expires <= 0 || time.Until(until) > 15*time.Minute {
		until = time.Now().Add(10 * time.Minute)
	}
	w := &ownerWait[envset.Proposal]{e: e, c: c, what: "proposal", ref: refCode, path: "/v2/env/proposals/" + id, until: until, nothing: "nothing was stored",
		maybe:  fmt.Sprintf("proposal %s could not be withdrawn and may still be committed by the owner until %s: check the approval page (discard the card with Ref %s), or afterwards the set's keys with `aqmas set check --from FILE %s`", refCode, until.Local().Format("15:04"), refCode, o.Path),
		status: func(p envset.Proposal) string { return p.Status },
		// The proposal it sent, not another one.
		same: func(got envset.Proposal) bool { return got.ID == id },
		after: func(got envset.Proposal) string {
			if got.Status == "committed" {
				return fmt.Sprintf("proposal %s was COMMITTED by the owner meanwhile: %s is at revision %d", refCode, o.Path, got.Result)
			}
			if got.Status != "" && got.Status != "pending" {
				return fmt.Sprintf("proposal %s is %s; nothing was stored", refCode, got.Status)
			}
			return ""
		}}
	giveUp := w.giveUp
	b.Title = p.Title // a new set's title is composed by the broker
	if !reflect.DeepEqual(b, p.Binding) || p.Commitment != req.Commitment || p.Operation != o.Op || p.Changes != changes || p.Status != "pending" || p.Ref != refCode ||
		p.NewSet != (req.Create != nil) || p.NewService != (req.Create != nil && req.Create.ServiceID != "") || len(p.Dropped)+len(p.Renamed) > 0 {
		return none, giveUp(errors.New("the broker's proposal differs from the submitted edit"))
	}
	what := o.Op + " into " + o.Path
	switch {
	case p.NewService:
		what = "create service and set " + o.Path + " (" + o.Op + ")"
	case p.NewSet:
		what = "create set " + o.Path + " (" + o.Op + ")"
	case o.Op == "import":
		what = "import into " + o.Path + ", replacing the whole set"
	}
	e.logf("proposed: %s, revision %d · Ref %s", what, p.Revision, p.Ref)
	e.logf("changes: %s", changeWords(p.Changes))
	e.logf("commitment %s", p.Commitment)
	e.logf("waiting for the owner to commit or discard on the approval page (compare Ref and commitment with the card; Ctrl-C withdraws)")
	commitment, set := p.Commitment, p.Set
	w.same = func(got envset.Proposal) bool { return got.ID == id && got.Commitment == commitment && got.Set == set }
	if p, err = w.wait(ctx, p); err != nil {
		return p, err
	}
	switch p.Status {
	case "committed":
		e.logf("committed: %s is at revision %d", o.Path, p.Result)
		if w := reviewWords(p); w != "" {
			e.logf("the owner changed the names before committing: %s", w)
		}
		return p, nil
	case "discarded":
		return p, &DecisionError{Status: "denied", What: "proposal " + p.Ref, Note: "the owner discarded it; nothing was stored", OwnerNote: p.OwnerNote}
	case "superseded":
		return p, &DecisionError{Status: "expired", What: "proposal " + p.Ref, Note: "superseded: the set, this host's admission or the organisation's policy changed before the owner decided; nothing was stored, propose again"}
	case "expired":
		return p, &DecisionError{Status: "expired", What: "proposal " + p.Ref, Note: "nobody decided within ten minutes; nothing was stored"}
	case "cancelled":
		return p, &DecisionError{Status: "cancelled", What: "proposal " + p.Ref}
	}
	return p, errors.New("unexpected proposal status")
}

// SetCheck is `aqmas set check --from FILE [PATH]`: the import rules applied
// here, nothing sent. Key names go to stdout, one per line; with a path, also
// what an import would add, replace and remove ("add NAME" ...). Problems go
// to stderr with their line number (only the file's syntax: a line whose name is
// not a well-formed name is one, by number only). Blocked names are not problems:
// they would reach the owner's card, which drops or renames them; stderr lists them
// with the reason. Never a value.
func (e *Env) SetCheck(ctx context.Context, from, path string) error {
	if path != "" && !envset.ValidPath(path) {
		return &UsageError{Msg: "expected an exact org/service/set path"}
	}
	raw, err := readImport(from)
	if err != nil {
		return err
	}
	defer clear(raw)
	names, problems := envset.CheckFile(raw)
	for _, n := range names {
		fmt.Fprintln(e.Stdout, n)
	}
	for _, p := range problems {
		e.logf("%s: %s", from, p)
	}
	// Blocked names import (the owner drops or renames each one on the card); say so.
	blocked := envset.Blocked(names)
	var said []string
	for _, n := range blocked {
		said = append(said, n+" ("+envset.BlockReason(n)+")")
	}
	if len(blocked) > 0 {
		e.logf("%s: %d name(s) are blocked: aqmas never delivers a value under them; the owner must drop each one or rename it on the card (or leave it out, or keep it in the app's own .env): %s", from, len(blocked), strings.Join(said, "; "))
	}
	// Not credential-shaped: the card lists these apart, with a warning (decision 261201-011454-03).
	var settings []string
	for _, n := range names {
		if envset.Deliverable(n) && !envset.CredentialShaped(n) {
			settings = append(settings, n)
		}
	}
	if len(settings) > 0 {
		e.logf("%s: %d setting(s), not credential-shaped: the owner's card lists them apart, as values that can change where a command sends credentials or what it runs; keep them in the app's own .env unless the set needs them: %s", from, len(settings), strings.Join(settings, ", "))
	}
	// What a checkout file can hold, as the writer decides it (envset.FileBytes).
	var quote, process []string
	for _, n := range envset.FileNotes(raw) {
		switch n.Class {
		case envset.FileQuote:
			quote = append(quote, n.Name)
		case envset.FileProcess:
			process = append(process, n.Name+" ("+n.Why+")")
		}
	}
	e.fileNotice(from+": ", quote, process)
	counts := fmt.Sprintf("%d key(s), %d blocked, %d setting(s), %d for process delivery only", len(names), len(blocked), len(settings), len(process))
	if len(problems) > 0 {
		return fmt.Errorf("%s would not import: %d problem(s); %s", from, len(problems), counts)
	}
	if path == "" {
		e.logf("%s would import: %s", from, counts)
		return nil
	}
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	old := []string{}
	b, err := e.envBinding(ctx, c, path)
	var ae *APIError
	switch {
	case err == nil:
		old = b.Names
	case errors.As(err, &ae) && ae.Code == "not_found":
		e.logf("no set %s for this host: an import with --create would propose creating it", path)
	default:
		return err
	}
	entries := make([]envset.Entry, len(names))
	for i, n := range names {
		entries[i] = envset.Entry{Name: n}
	}
	changes, err := envset.Edit{Op: "import", Entries: entries}.Changes(old)
	if err != nil {
		return err
	}
	for _, c := range strings.Split(changes, ",") {
		if name, kind, ok := strings.Cut(c, ":"); ok {
			fmt.Fprintln(e.Stdout, kind, name)
		}
	}
	e.logf("%s would import into %s: %s; %s", from, path, cmp.Or(changeWords(changes), "no keys"), counts)
	return nil
}
func (e *Env) envRelease(ctx context.Context, c *APIClient, b envset.Binding, mode, why string, ttl int, quote bool) (envset.Collection, error) {
	return e.envReleaseOf(ctx, c, b, mode, why, ttl, quote, nil, false)
}

// envReleaseOf asks for a release of only (nil: every key) and, with files, says this CLI
// delivers file entries as files (0.19.0).
func (e *Env) envReleaseOf(ctx context.Context, c *APIClient, b envset.Binding, mode, why string, ttl int, quote bool, only []string, files bool) (envset.Collection, error) {
	var empty envset.Collection
	why, err := e.checkWhy(why)
	if err != nil {
		return empty, err
	}
	var v envset.Release
	// name_rules 2: this CLI delivers every name a set may hold (0.13.0); without it a
	// broker refuses a set with names an older CLI would not deliver.
	// file_quote: this file checkout writes single-quoted values (--quote, 0.15.0); a
	// broker refuses, before the owner is asked, a file checkout it knows cannot be written.
	req := map[string]any{"binding": b, "mode": mode, "reason": why, "ttl_seconds": ttl, "name_rules": 2}
	if mode == "file" && quote {
		req["file_quote"] = true
	}
	if only != nil {
		req["only"] = only
	}
	if files {
		req["files"] = true
	}
	if err = c.do(ctx, "POST", "/v2/env/requests", req, &v); err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(v.Binding, b) || v.Mode != mode || v.Status != "pending" || !safeID(v.ID) || !slices.Equal(v.Only, only) || !files && v.Files != nil {
		if safeID(v.ID) {
			// Not what was asked (a broker older than 0.19.0 ignores only and asks for the
			// whole set): withdraw it so that no release of more is left behind.
			bg, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = c.do(bg, "POST", "/v2/env/requests/"+v.ID+"/cancel", nil, nil)
			cancel()
		}
		if only != nil && v.Only == nil {
			return empty, errors.New("the broker does not release some keys only (--only needs aqmas 0.19.0 on the bastion); the request was withdrawn")
		}
		return empty, errors.New("invalid env request response")
	}
	asked := v
	id := v.ID
	end := time.Now().Add(min(time.Until(time.UnixMilli(v.Deadline))+2*time.Minute, 24*time.Hour))
	e.logf("awaiting %s release of %s revision %d; open the approval page · Ref %s", mode, b.Path, b.Revision, RefCode(id))
	defer func() {
		if ctx.Err() != nil {
			bg, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = c.do(bg, "POST", "/v2/env/requests/"+id+"/cancel", nil, nil)
		}
	}()
	notice := false
	for {
		if err = sleepCtx(ctx, time.Second); err != nil {
			return empty, err
		}
		v = envset.Release{}
		if err = c.do(ctx, "GET", "/v2/env/requests/"+id, nil, &v); err != nil {
			return empty, err
		}
		if !reflect.DeepEqual(v.Binding, b) || v.ID != id || v.Mode != mode || !slices.Equal(v.Only, asked.Only) || !slices.Equal(v.Files, asked.Files) {
			return empty, errors.New("release binding changed")
		}
		switch v.Status {
		case "pending":
			if time.Now().After(end) {
				return empty, &DecisionError{Status: "expired", What: "env request"}
			}
			continue
		case "approved":
			if !safeID(v.Grant) || v.Consumed || v.Until <= e.now().UnixMilli() {
				return empty, errors.New("invalid or already collected grant")
			}
		default:
			return empty, &DecisionError{Status: v.Status, What: "env release", OwnerNote: v.OwnerNote}
		}
		var out envset.Collection
		err = c.do(ctx, "POST", "/v2/grants/"+v.Grant+"/collect", nil, &out)
		var ae *APIError
		if errors.As(err, &ae) && ae.HTTPStatus == 423 && ae.Code == "locked" {
			if !notice {
				e.logf("%s", lockedNotice(ae))
				notice = true
			}
			continue
		}
		if err != nil {
			return empty, err
		}
		v.Consumed = true
		return checkCollected(b, v, out)
	}
}

// checkCollected verifies a collection against the release it was approved as: every
// delivered name is one of the reviewed revision's, each once. A name this CLI blocks is
// never handed over, whatever the broker sent; a name the broker withheld (its rules may be
// newer) must say so.
func checkCollected(b envset.Binding, v envset.Release, out envset.Collection) (envset.Collection, error) {
	var empty envset.Collection
	got := envset.Names(out.Entries)
	// Exactly the keys asked for (only), and a file only where the release says so.
	names := envset.Released(b.Names, v.Only)
	if !reflect.DeepEqual(out.Release, v) || envset.CheckEntries(out.Entries) != nil || slices.ContainsFunc(got, func(n string) bool { return !slices.Contains(names, n) }) ||
		slices.ContainsFunc(out.Entries, func(x envset.Entry) bool { return x.IsFile() != slices.Contains(v.Files, x.Name) }) {
		wipe(out.Entries)
		return empty, errors.New("collected env release does not match the reviewed revision")
	}
	withheld := envset.Blocked(names)
	for _, n := range names {
		if !slices.Contains(got, n) && !slices.Contains(withheld, n) {
			if !slices.Contains(out.Withheld, n) {
				wipe(out.Entries)
				return empty, errors.New("collected env release does not match the reviewed revision")
			}
			withheld = append(withheld, n)
		}
	}
	out.Entries = slices.DeleteFunc(out.Entries, func(x envset.Entry) bool { return slices.Contains(withheld, x.Name) })
	slices.Sort(withheld)
	out.Withheld = withheld
	if len(out.Entries) == 0 {
		return empty, errors.New("nothing was delivered: every name of " + b.Path + " is withheld (blocked)")
	}
	return out, nil
}

// runWithFiles is aqmas run --files: the files go to a private RAM directory for as long
// as the command runs (not exec: aqmas waits, then removes them and checks the grant in).
func (e *Env) runWithFiles(ctx context.Context, c *APIClient, o EnvOptions, exe string, out envset.Collection) error {
	_ = ReapEnv()
	var id [8]byte
	rand.Read(id[:])
	slot := "env-run-" + hex.EncodeToString(id[:])
	r := checkoutRecord{Path: o.Path, Mode: "process", Grant: out.Release.Grant, Names: envset.Names(out.Entries), Until: out.Release.Until}
	g, err := e.grantFiles(slot, r, "", out.Entries, false, false)
	wipe(out.Entries)
	if err != nil {
		return err
	}
	defer func() {
		if err := g.remove(); err != nil {
			e.logf("could not remove the files of %s: %v; aqmas reap-checkouts removes them", o.Path, err)
		}
		end, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.do(end, "POST", "/v2/env/grants/"+out.Release.Grant+"/checkin", nil, nil)
	}()
	env := append(baseEnv(), entryEnv(g.entries)...)
	if o.Run != nil {
		return o.Run(exe, o.Command, env)
	}
	code, err := e.runChild(ctx, o.Command, env)
	if err == nil && code != 0 {
		err = &ChildExit{Code: code}
	}
	return err
}

// baseEnv is what a delivered command inherits from aqmas's own environment.
func baseEnv() []string {
	env := []string{}
	for _, n := range []string{"HOME", "PATH", "USER", "LANG", "TMPDIR", "TERM"} {
		if v, ok := os.LookupEnv(n); ok {
			env = append(env, n+"="+v)
		}
	}
	return env
}

func entryEnv(entries []envset.Entry) []string {
	out := make([]string, 0, len(entries))
	for _, x := range entries {
		out = append(out, x.Name+"="+x.Value)
	}
	return out
}

// ChildExit is a command aqmas ran and waited for (aqmas run --files): its exit status
// (128+signal when killed) becomes aqmas's own.
type ChildExit struct{ Code int }

func (e *ChildExit) Error() string { return fmt.Sprintf("the command exited with status %d", e.Code) }

type checkoutRecord struct {
	Path, Mode, Grant, Link, CWD, Base string
	Names                              []string
	Until                              int64
	Dev, Ino                           uint64
	// Files (0.19.0) are the file names written under the grant directory's files/.
	Files []string `json:",omitempty"`
}

func (e *Env) envSlot(cfg *Config, path, mode string) (string, error) {
	cert, err := os.ReadFile(expandHome(cfg.ClientCert))
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s", cfg.Server, cfg.ServerCASHA256, path, mode, cert)
	return "env-" + hex.EncodeToString(h.Sum(nil)), nil
}

// EnvOptions is one delivery of an env set or a secret.
type EnvOptions struct {
	Path string
	// Mode: process (run), file (checkout), shell (checkout-shell) or get
	// (print one secret's value).
	Mode string
	Why  string
	File string // file mode: the link to create
	// Quote (file mode, --quote) writes values that need it single-quoted (NAME='value');
	// without it a checkout file holds bare values only (envset.FileBytes).
	Quote   bool
	TTL     int // seconds; 0: the organisation's default; -1: indefinite
	Command []string
	// EnvName renames the one variable of a secret or a one-key set (process mode).
	EnvName string
	// Run, when set, starts the command and returns instead of replacing this
	// process (the MCP server). env is the child's complete environment.
	Run func(exe string, argv, env []string) error
	// Only (0.19.0) releases these keys of the set and no other (sorted; nil: all).
	Only []string
	// Files (0.19.0, --files) delivers file entries as RAM-backed files, their variables
	// holding the paths.
	Files bool
	// Print (get --print) writes the value although stdout is a terminal.
	Print bool
}

// terminalUnsafe reports a value that would do more on a terminal than show its text: a
// control character other than a line break or a tab (escape sequences start with one).
func terminalUnsafe(value string) bool {
	return strings.ContainsFunc(value, func(r rune) bool { return r != '\n' && r != '\t' && unicode.IsControl(r) })
}

// EnvUse delivers with the classic argument list (run, checkout, checkout-shell).
func (e *Env) EnvUse(ctx context.Context, path, mode, why, file string, ttl int, command []string) error {
	return e.EnvDeliver(ctx, EnvOptions{Path: path, Mode: mode, Why: why, File: file, TTL: ttl, Command: command})
}

// EnvDeliver asks for one release of a set and hands it over in o.Mode.
func (e *Env) EnvDeliver(ctx context.Context, o EnvOptions) error {
	path, mode, why, file, ttl, command := o.Path, o.Mode, o.Why, o.File, o.TTL, o.Command
	if o.Quote && mode != "file" {
		return &UsageError{Msg: "--quote goes with aqmas checkout --file"}
	}
	if o.EnvName != "" && mode != "process" {
		return &UsageError{Msg: "--env renames the variable for aqmas run only"}
	}
	// --env chooses the variable on this host: any name aqmas delivers under.
	if o.EnvName != "" && !envset.Deliverable(o.EnvName) {
		return &UsageError{Msg: "--env: aqmas does not deliver under that name: names are " + envset.NameRule}
	}
	cfg, c, err := e.authedClient()
	if err != nil {
		return err
	}
	info, err := e.envSetInfo(ctx, c, path)
	if err != nil {
		return err
	}
	b, files := info.Binding, info.FileDelivery
	only := o.Only
	if only != nil {
		if err := envset.CheckOnly(only, b.Names); err != nil {
			return &UsageError{Msg: "--" + err.Error() + " (keys: " + strings.Join(b.Names, ", ") + ")"}
		}
	}
	names := envset.Released(b.Names, only)
	if (mode == "get" || o.EnvName != "") && len(names) != 1 {
		if mode == "get" {
			return &UsageError{Msg: fmt.Sprintf("aqmas get prints one secret, or one key of a set with --only NAME; %s holds %d values: use aqmas run %s --why \"...\" -- COMMAND", path, len(names), path)}
		}
		return &UsageError{Msg: fmt.Sprintf("--env renames the variable of a secret; %s holds %d values", path, len(names))}
	}
	fileKeys := envset.Released(info.Files, only)
	if mode == "get" {
		o.Files = true // get writes a file's bytes as they are
	}
	if len(fileKeys) > 0 && !o.Files {
		return &UsageError{Msg: fmt.Sprintf("%s %s stored as files: add --files to get them as files, or --only to leave them out", strings.Join(fileKeys, ", "), map[bool]string{true: "is", false: "are"}[len(fileKeys) == 1])}
	}
	if len(fileKeys) > 0 && o.EnvName != "" {
		return &UsageError{Msg: "--env renames a variable holding a value, not a file"}
	}
	// A blocked name stored in the set (it was blocked after it was stored) is withheld:
	// never delivered, under it or under --env, until the owner renames or drops it.
	withheld := envset.Blocked(names)
	if len(withheld) == len(names) {
		return fmt.Errorf("every name of %s is blocked, so nothing would be delivered (%s): ask the owner to rename or drop them in the Vault", path, withheldWords(withheld))
	}
	if len(withheld) > 0 {
		e.logf("withheld, not delivered: %s; the owner can rename or drop them in the Vault", withheldWords(withheld))
	}
	var exe string
	switch mode {
	case "get":
		if len(command) > 0 {
			return &UsageError{Msg: "get takes no command; use aqmas run PATH --why \"...\" -- COMMAND"}
		}
		// Before the owner is asked: on a terminal the value would stay in its scrollback.
		if e.StdoutIsTTY && !o.Print {
			return errors.New("refusing to print a secret to the terminal: capture it (VALUE=$(aqmas get ...)) or redirect it (aqmas get ... > FILE); --print shows it here")
		}
	case "process":
		if len(command) == 0 {
			return &UsageError{Msg: "run needs -- COMMAND"}
		}
		exe, err = exec.LookPath(command[0])
		if err != nil {
			return err
		}
	case "shell":
		if e.StdoutIsTTY {
			return errors.New("refusing shell exports to terminal; use eval with command substitution")
		}
		// Before the owner is asked: an earlier shell checkout of this set that was never
		// checked in would make this one fail after the values (and files) were collected.
		if slot, err := e.envSlot(cfg, path, mode); err == nil {
			if d, err := trustedDir(e.Paths.ConfigDir, true); err == nil {
				_, rerr := readRecord(d, slot)
				d.Close()
				if rerr == nil {
					return fmt.Errorf("%s is already checked out to a shell: eval \"$(aqmas checkin-shell %s)\" first", path, path)
				}
			}
		}
	case "file":
		// Before the owner is asked: a value the file cannot carry would be refused only
		// after the approval, with the release used up (the broker refuses it too).
		if files != nil {
			d := files.Without(withheld).Without(slices.DeleteFunc(slices.Clone(b.Names), func(n string) bool { return slices.Contains(names, n) }))
			// The broker's lists name keys of this set only: anything else is not
			// printed or acted on.
			d = d.Without(slices.DeleteFunc(slices.Concat(d.Quote, d.Process, d.Unknown), func(n string) bool { return slices.Contains(b.Names, n) && envset.ValidName(n) }))
			if err = d.Refusal(o.Quote); err != nil {
				return err
			}
			if len(d.Unknown) > 0 {
				e.logf("not checked before the approval (stored before the broker recorded which values a file can carry): %s; if one cannot be written, the checkout fails after the owner approves, and aqmas run delivers it", strings.Join(d.Unknown, ", "))
			}
		}
		if err = filePreflight("", file); err != nil {
			return err
		}
	default:
		return errors.New("unknown env mode")
	}
	for _, n := range names {
		if slices.Contains(withheld, n) {
			continue
		}
		if o.EnvName != "" {
			n = o.EnvName
		}
		if _, ok := os.LookupEnv(n); ok && mode != "file" && mode != "get" {
			return fmt.Errorf("refusing to replace inherited %s (unset it, or for a secret choose another name with --env)", n)
		}
	}
	if len(fileKeys) > 0 && mode != "get" {
		// Before the owner is asked: files need a private RAM-backed directory.
		root, err := ramRoot()
		if err != nil {
			return errors.New("--files needs a verified private RAM-backed XDG_RUNTIME_DIR (the files must not reach a disk)")
		}
		root.Close()
	}
	out, err := e.envReleaseOf(ctx, c, b, mode, why, ttl, o.Quote, only, o.Files)
	if err != nil {
		return err
	}
	if extra := slices.DeleteFunc(slices.Clone(out.Withheld), func(n string) bool { return slices.Contains(withheld, n) }); len(extra) > 0 {
		e.logf("withheld by the broker, not delivered (its name rules are newer than this CLI's): %s; the owner can rename or drop them in the Vault", strings.Join(extra, ", "))
	}
	if mode == "get" {
		// What a host stored may hold escape sequences the owner never saw (a card lists
		// key names, not values): on a terminal only plain text is written.
		if e.StdoutIsTTY && utf8.ValidString(out.Entries[0].Value) && terminalUnsafe(out.Entries[0].Value) {
			return errors.New("refusing to write a value that holds control characters to the terminal: capture it (VALUE=$(aqmas get ...)) or redirect it (aqmas get ... > FILE)")
		}
		if out.Entries[0].IsFile() {
			if e.StdoutIsTTY && !utf8.ValidString(out.Entries[0].Value) {
				return errors.New("refusing to write a binary file to the terminal: redirect it (aqmas get ... > FILE) or use aqmas run --files")
			}
			// A file's bytes exactly as stored: aqmas get PATH > cert.pem.
			_, err = io.WriteString(e.Stdout, out.Entries[0].Value)
			return err
		}
		// The one value and a newline, nothing else: `$(aqmas get ...)` drops the newline.
		_, err = io.WriteString(e.Stdout, out.Entries[0].Value+"\n")
		return err
	}
	if mode == "process" && len(envset.FileNames(out.Entries)) > 0 {
		return e.runWithFiles(ctx, c, o, exe, out)
	}
	if mode == "process" {
		env := []string{}
		for _, n := range []string{"HOME", "PATH", "USER", "LANG", "TMPDIR", "TERM"} {
			if v, ok := os.LookupEnv(n); ok {
				env = append(env, n+"="+v)
			}
		}
		for _, x := range out.Entries {
			name := x.Name
			if o.EnvName != "" {
				name = o.EnvName
			}
			env = append(env, name+"="+x.Value)
		}
		if o.Run != nil {
			return o.Run(exe, command, env)
		}
		return syscall.Exec(exe, command, env)
	}
	slot, err := e.envSlot(cfg, path, mode)
	if err != nil {
		return err
	}
	r := checkoutRecord{Path: path, Mode: mode, Grant: out.Release.Grant, Names: envset.Names(out.Entries), Until: out.Release.Until}
	if mode == "file" {
		return e.fileCheckout(slot, "", file, r, out.Entries, o.Quote)
	}
	exports := out.Entries
	if len(envset.FileNames(out.Entries)) > 0 {
		// The files sit in a RAM directory a holder removes at checkin-shell or expiry; the
		// exports carry their paths.
		gd, err := e.grantFiles(slot, r, "", out.Entries, false, true)
		wipe(out.Entries)
		if err != nil {
			return err
		}
		exports = gd.entries
		r = gd.r
	}
	if err = e.saveShell(slot, r); err != nil {
		if len(r.Files) > 0 {
			dropGrant(slot, r)
		}
		return err
	}
	_, err = io.WriteString(e.Stdout, shellExports(exports))
	if err == nil {
		e.logf("shell-mode release: children inherit these values until checkin-shell; other processes of this user may read them")
	}
	return err
}

// withheldWords lists blocked names with the reason for each.
func withheldWords(names []string) string {
	var out []string
	for _, n := range names {
		out = append(out, n+" (blocked: "+envset.BlockReason(n)+")")
	}
	return strings.Join(out, "; ")
}

func shellExports(entries []envset.Entry) string {
	var buf strings.Builder
	buf.WriteString("if [ -z \"${BASH_VERSION-}\" ]; then printf '%s\\n' 'aqmas: shell checkout requires Bash' >&2; false\nelif ")
	for i, x := range entries {
		if i > 0 {
			buf.WriteString(" || ")
		}
		fmt.Fprintf(&buf, "builtin declare -p %s >/dev/null 2>&1", x.Name)
	}
	buf.WriteString("; then printf '%s\\n' 'aqmas: destination variable exists; no exports applied' >&2; false\nelse\n")
	for _, x := range entries {
		fmt.Fprintf(&buf, "export %s='%s'\n", x.Name, strings.ReplaceAll(x.Value, "'", "'\\''"))
	}
	buf.WriteString("fi\n")
	return buf.String()
}

func openImport(path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err := trustedDir(filepath.Dir(abs), false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), filepath.Base(abs), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != os.Geteuid() || st.Nlink != 1 || st.Mode&0022 != 0 {
		unix.Close(fd)
		return nil, errors.New("import requires a trusted owned regular file")
	}
	return os.NewFile(uintptr(fd), "env import"), nil
}
func (e *Env) saveShell(slot string, r checkoutRecord) error {
	dir, err := trustedDir(e.Paths.ConfigDir, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	return writeNewAt(dir, slot, mustMetadata(r))
}
func mustMetadata(r checkoutRecord) []byte { b, _ := json.Marshal(r); return b }
func (e *Env) EnvCheckin(ctx context.Context, path, mode string) error {
	if !envset.ValidPath(path) {
		return errors.New("invalid set path")
	}
	if mode == "shell" && e.StdoutIsTTY {
		return errors.New("refusing shell output to terminal; use eval with command substitution")
	}
	cfg, c, err := e.authedClient()
	if err != nil {
		return err
	}
	slot, err := e.envSlot(cfg, path, mode)
	if err != nil {
		return err
	}
	var r checkoutRecord
	if mode == "file" {
		r, err = e.fileCheckin(slot, path)
	} else {
		var d *os.File
		d, err = trustedDir(e.Paths.ConfigDir, true)
		if err != nil {
			return err
		}
		defer d.Close()
		r, err = readRecord(d, slot)
		if err == nil {
			if r.Path != path || r.Mode != "shell" || !safeID(r.Grant) {
				return errors.New("wrong shell record")
			}
			for _, n := range r.Names {
				// Any name: a checkout from before a name was blocked must still be checked in.
				if !envset.ValidName(n) {
					return errors.New("unsafe shell record")
				}
			}
			var b strings.Builder
			b.WriteString("if [ -n \"${BASH_VERSION-}\" ]")
			for _, n := range r.Names {
				fmt.Fprintf(&b, " && { ! builtin declare -p %s >/dev/null 2>&1 || [[ $(builtin declare -p %s) == 'declare -x %s='* ]]; }", n, n, n)
			}
			b.WriteString("; then\n")
			for _, n := range r.Names {
				fmt.Fprintf(&b, "builtin unset -v %s\n", n)
			}
			b.WriteString("else printf '%s\\n' 'aqmas: changed shell variable attributes; inspect manually' >&2; false; fi\n")
			if _, err = io.WriteString(e.Stdout, b.String()); err != nil {
				return err
			}
			err = unlinkAt(d, slot)
			if err == nil {
				err = shellFilesCheckin(slot, path, r.Grant)
			}
		}
	}
	if err != nil {
		return err
	}
	return c.do(ctx, "POST", "/v2/env/grants/"+r.Grant+"/checkin", nil, nil)
}

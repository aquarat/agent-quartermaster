package cmdcheck

import (
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

// span is where a finding points: an argv word (or StdinWord) and a byte range in it.
type span struct{ word, start, end int }

// locator maps a byte range of a script's source to a span of the signed command.
type locator func(start, end int) span

// cword is one word of a command, from the argv or from a parsed script.
type cword struct {
	val  string              // the word's value, when lit
	lit  bool                // the value is known before the command runs
	glob bool                // an unquoted glob or brace expansion the shell expands (scripts only)
	at   span                // the whole word
	sub  func(s, e int) span // a byte range of val as a span (the whole word when not exact)
	src  *syntax.Word        // the parsed word (scripts only)
	// pattern: a word that is not lit, as a glob of what it can be ($HOME as /home/u, any
	// other expansion as *); "" unless it starts with literal text or $HOME.
	pattern string
	// cwd: the working directory a relative path in the word is read against ("" is the
	// login user's home).
	cwd string
}

func argvWord(i int, w, cwd string) cword {
	return cword{val: w, lit: true, at: span{i, 0, len(w)}, sub: func(s, e int) span { return span{i, s, e} }, cwd: cwd}
}

// subWord is the part of w from byte off on (an option's attached value: -o/path, --x=v).
func subWord(w cword, off int) cword {
	off = min(max(off, 0), len(w.val))
	c := w
	c.val = w.val[off:]
	c.at = w.sub(off, len(w.val))
	sub := w.sub
	c.sub = func(s, e int) span { return sub(s+off, e+off) }
	return c
}

// joinWords is the words joined by single spaces (ssh's remote command, watch's command, an
// echo's text), with ranges mapped back to the word they fall in.
func joinWords(ws []cword) cword {
	vals := make([]string, len(ws))
	offs := make([]int, len(ws))
	lit, o := true, 0
	for i, w := range ws {
		vals[i], offs[i] = w.val, o
		o += len(w.val) + 1
		lit = lit && w.lit
	}
	j := cword{val: strings.Join(vals, " "), lit: lit, at: ws[0].at}
	if len(ws) == 1 {
		j.src = ws[0].src
	}
	j.sub = func(s, e int) span {
		i := 0
		for i+1 < len(ws) && offs[i+1] <= s {
			i++
		}
		n := len(ws[i].val)
		s, e = min(max(s-offs[i], 0), n), min(max(e-offs[i], 0), n)
		return ws[i].sub(s, max(s, e))
	}
	return j
}

// Where a command's stdin comes from.
type inKind int

const (
	inNone inKind = iota // /dev/null or unknown
	inTop                // the request's own stdin bytes
	inPipe               // the output of the previous pipeline stage
	inDoc                // a here-document or here-string
	inFile               // a file redirected in (< FILE)
)

// Producers of a pipe.
const (
	prodDownload = "download"
	prodDecode   = "decode"
	prodOther    = "other"
)

type input struct {
	kind     inKind
	stdin    []byte // inTop
	producer string // inPipe
	from     span   // inPipe: the producing command
	doc      *cword // inDoc: the body; inPipe: an echo's literal text; inFile: the file
}

type analyzer struct {
	findings []Finding
	nodes    int
	scripts  int
	funcs    map[string]bool // functions and aliases defined in the scripts so far
	written  map[string]bool // literal paths the command writes (to refuse running them)
	cwd      string          // the working directory of the command ("" is the login user's home)
	trails   int             // commands read behind a first word that is in no list (rules.go trailing)
}

func (a *analyzer) add(code string, at span) {
	sev := SeverityOf(code)
	if sev == "" {
		panic("cmdcheck: unknown code " + code)
	}
	a.findings = append(a.findings, Finding{Code: code, Severity: sev, Word: at.word, Start: at.start, End: at.end})
}

// progName is the lower-cased base name of a program word.
func progName(v string) string { return strings.ToLower(path.Base(v)) }

var posixShells = set("sh", "bash", "dash", "ash", "ksh", "ksh93", "mksh", "pdksh", "oksh", "loksh", "rbash", "yash", "posh", "lksh")

// otherShells are read by no parser here: a script for one is refused. zsh is among them: its
// glob qualifiers, parameter flags and precommand modifiers run code in ways the bash parser
// does not model.
var otherShells = set("zsh", "rzsh", "fish", "csh", "tcsh", "nu", "elvish", "xonsh", "pwsh", "powershell", "rc", "es", "ion", "oil", "osh", "ysh", "murex")

func set(l ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range l {
		m[x] = true
	}
	return m
}

// buildSuffixes are what distributions append to the name of another build of a program
// (bash-static, busybox.static, python3.11-dbg, vim.tiny, emacs-nox).
var buildSuffixes = []string{"static", "dbg", "debug", "minimal", "basic", "tiny", "nox", "gtk", "gtk3", "athena", "lucid", "motif"}

// stem is a program name without a build suffix.
func stem(name string) string {
	for _, s := range buildSuffixes {
		if b, ok := strings.CutSuffix(name, s); ok && (strings.HasSuffix(b, "-") || strings.HasSuffix(b, ".")) && len(b) > 1 {
			return b[:len(b)-1]
		}
	}
	return name
}

// shellName: a shell, also with a version or build suffix (bash5.2, zsh-5.9, bash-static);
// "" otherwise.
func shellName(name string) string {
	name = stem(name)
	if posixShells[name] || otherShells[name] {
		return name
	}
	base := strings.TrimRight(name, "0123456789.-")
	if base != name && (posixShells[base] || otherShells[base]) {
		return base
	}
	return ""
}

// stdinPath: a path that names the process's own stdin.
func stdinPath(v string) bool {
	switch path.Clean(v) {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "/proc/thread-self/fd/0":
		return true
	}
	return false
}

// simple analyses one command: its words (literal or not) and where its stdin comes from.
// Wrappers (sudo, env, timeout, ...) are looked through; shells have their script read;
// then the program's own rules apply.
func (a *analyzer) simple(ws []cword, in input, depth int) {
	dyn := false // arguments are appended when the command runs (xargs, find -exec)
	for guard := 0; len(ws) > 0; guard++ {
		w0 := ws[0]
		if guard == MaxWrappers {
			a.add("limits.wrappers", w0.at)
			return
		}
		if !w0.lit {
			a.add("dynamic.command-name", w0.at)
			return
		}
		if !a.nameOK(w0) {
			return
		}
		name := stem(progName(w0.val))
		inner, done := a.unwrap(name, ws, in, depth, &dyn)
		if done {
			return
		}
		if inner == nil {
			a.program(name, ws, in, depth, dyn)
			return
		}
		ws = inner
	}
}

// nameOK refuses a program name that is not plain: outside printable ASCII (homoglyphs,
// invisible characters), a glob or a brace expansion, or a file this command wrote.
func (a *analyzer) nameOK(w cword) bool {
	v := w.val
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			if v[i] == ' ' && i > 0 { // "/opt/my tool/bin/x": a space in a path is plain
				continue
			}
			a.add("obfuscation.non-ascii-name", w.at)
			return false
		}
	}
	if !utf8.ValidString(v) {
		a.add("obfuscation.non-ascii-name", w.at)
		return false
	}
	if w.glob {
		a.add("obfuscation.glob-name", w.at)
		return false
	}
	if a.written[cleanWritten(v)] {
		a.add("dynamic.write-exec", w.at)
		return false
	}
	return true
}

func cleanWritten(p string) string {
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

// remember notes a path the command writes, so that running or sourcing it is refused.
func (a *analyzer) remember(p string) {
	if p != "" {
		a.written[cleanWritten(p)] = true
		if !strings.Contains(p, "/") {
			a.written[cleanWritten("./"+p)] = true
		}
	}
}

// dynScript reports a script (or sourced file) that is computed when the command runs: as a
// download or a decoder run as code when it is the output of one.
func (a *analyzer) dynScript(w cword, code string) {
	if p := wordProducer(w.src); p == prodDownload {
		code = "network.pipe-to-shell"
	} else if p == prodDecode {
		code = "obfuscation.decode-exec"
	}
	a.add(code, w.at)
}

// scriptWord reads a script given as a word (sh -c WORD).
func (a *analyzer) scriptWord(w cword, lang syntax.LangVariant, in input, depth int) {
	if !w.lit {
		a.dynScript(w, "dynamic.script")
		return
	}
	a.script(w.val, func(s, e int) span { return w.sub(s, e) }, lang, in, depth, w.at)
}

// scriptFile: a shell or interpreter runs the file w. A file named by the command's own stdin
// is the stdin script; a file it wrote, or a computed one, is refused; otherwise it cannot be
// shown.
func (a *analyzer) scriptFile(w cword, in input, lang syntax.LangVariant, depth int, shell bool) {
	switch {
	case !w.lit:
		a.dynScript(w, "dynamic.script")
	case a.written[cleanWritten(w.val)]:
		a.add("dynamic.write-exec", w.at)
	case stdinPath(w.val):
		if shell {
			a.stdinScript(in, lang, depth, w.at)
		} else {
			a.stdinCode(in, w.at)
		}
	default:
		a.add("script.file", w.at)
	}
}

// stdinScript: a shell reads its script from stdin.
func (a *analyzer) stdinScript(in input, lang syntax.LangVariant, depth int, at span) {
	switch in.kind {
	case inTop:
		stdinAt := span{StdinWord, 0, len(in.stdin)}
		a.script(string(in.stdin), func(s, e int) span { return span{StdinWord, s, e} }, lang, input{}, depth, stdinAt)
	case inPipe:
		switch in.producer {
		case prodDownload:
			a.add("network.pipe-to-shell", in.from)
		case prodDecode:
			a.add("obfuscation.decode-exec", in.from)
		default:
			a.add("dynamic.pipe-to-shell", at)
			if in.doc != nil && in.doc.lit {
				a.scriptWord(*in.doc, lang, input{}, depth)
			}
		}
	case inDoc:
		if in.doc != nil {
			a.scriptWord(*in.doc, lang, input{}, depth)
		}
	case inFile:
		if in.doc != nil {
			a.scriptFile(*in.doc, input{}, lang, depth, true)
		}
	}
}

// stdinCode: an interpreter reads its program from stdin.
func (a *analyzer) stdinCode(in input, at span) {
	switch in.kind {
	case inTop:
		a.add("script.interpreter-code", span{StdinWord, 0, len(in.stdin)})
	case inPipe:
		switch in.producer {
		case prodDownload:
			a.add("network.pipe-to-shell", in.from)
		case prodDecode:
			a.add("obfuscation.decode-exec", in.from)
		default:
			a.add("dynamic.pipe-to-shell", at)
		}
	case inDoc:
		if in.doc != nil {
			a.add("dynamic.heredoc-interpreter", in.doc.at)
		}
	case inFile:
		if in.doc != nil {
			a.scriptFile(*in.doc, input{}, 0, 0, false)
		}
	}
}

func isNumber(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isAssign(v string) bool {
	n, _, ok := strings.Cut(v, "=")
	if !ok || n == "" {
		return false
	}
	for i, r := range n {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

var execWords = []string{"exec(", "eval(", "system(", "popen", "subprocess", "spawn", "child_process", "function(", "`", "compile(", "__import__", "execsync", "shell_exec", "passthru", "proc_open"}
var decodeWords = []string{"b64decode", "base64", "fromcharcode", "unhexlify", "fromhex", "decode('hex", "decode(\"hex", "zlib", "marshal.loads", "codecs.decode", "atob(", "unpack(", "\\x", "chr("}

// decodeExecText: inline code that decodes something and runs it.
func decodeExecText(s string) bool {
	l := strings.ToLower(s)
	ex := slices.ContainsFunc(execWords, func(w string) bool { return strings.Contains(l, w) })
	de := slices.ContainsFunc(decodeWords, func(w string) bool { return strings.Contains(l, w) })
	return ex && de
}

// encodedBlob: a long run of base64 or hex digits, or many \xHH escapes.
func encodedBlob(s string) bool {
	run, hex, esc := 0, 0, 0
	upper, lower, digit := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		isB64 := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '='
		if isB64 {
			run++
			upper = upper || c >= 'A' && c <= 'Z'
			lower = lower || c >= 'a' && c <= 'z'
			digit = digit || c >= '0' && c <= '9'
			if run >= 100 && upper && lower && digit {
				return true
			}
		} else {
			run, upper, lower, digit = 0, false, false, false
		}
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' {
			hex++
			if hex >= 160 {
				return true
			}
		} else {
			hex = 0
		}
		if c == '\\' && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] >= '0' && s[i+1] <= '7') {
			esc++
			if esc >= 16 {
				return true
			}
		}
	}
	return false
}

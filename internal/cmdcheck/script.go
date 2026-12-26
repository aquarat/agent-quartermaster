package cmdcheck

import (
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

// script parses and checks one shell script. loc maps its source offsets to the signed
// command; at is the whole script; in is where its commands read stdin from.
func (a *analyzer) script(src string, loc locator, lang syntax.LangVariant, in input, depth int, at span) {
	if lang == 0 {
		lang = syntax.LangBash
	}
	a.scripts++
	switch {
	case depth > MaxDepth:
		a.add("limits.depth", at)
		return
	case len(src) > MaxScriptBytes:
		a.add("limits.script-size", at)
		return
	case !utf8.ValidString(src) || strings.ContainsRune(src, 0):
		a.add("script.unparsable", at)
		return
	}
	off, warned := 0, false
	for _, line := range strings.SplitAfter(src, "\n") {
		n := len(strings.TrimRight(line, "\n"))
		if n > MaxLineBytes {
			a.add("limits.line", loc(off, off+n))
			return
		}
		if n > WarnLineBytes && !warned {
			a.add("readability.long-line", loc(off, off+n))
			warned = true
		}
		off += len(line)
	}
	f, err := syntax.NewParser(syntax.Variant(lang)).Parse(strings.NewReader(src), "")
	if err != nil {
		a.add("script.unparsable", at)
		return
	}
	s := &scriptRun{a: a, loc: loc, at: at, depth: depth, in: in, pipeIn: map[*syntax.Stmt]*syntax.CallExpr{}, named: map[syntax.Node]bool{}}
	if !s.prepass(f) {
		return
	}
	syntax.Walk(f, s.visit)
}

type scriptRun struct {
	a      *analyzer
	loc    locator
	at     span
	depth  int
	in     input
	pipeIn map[*syntax.Stmt]*syntax.CallExpr // a pipeline stage and the command before it
	named  map[syntax.Node]bool              // nodes already reported as a program name
}

func (s *scriptRun) span(n syntax.Node) span {
	return s.loc(int(n.Pos().Offset()), int(n.End().Offset()))
}

// prepass counts nodes, nesting, commands and pipeline stages, and records which command
// feeds which pipeline stage. It returns false when a limit refused the script.
func (s *scriptRun) prepass(f *syntax.File) bool {
	var stack []syntax.Node
	nest, maxNest, commands, longest := 0, 0, 0, 0
	var longPipe syntax.Node
	compound := func(n, parent syntax.Node) bool {
		switch n.(type) {
		case *syntax.Subshell, *syntax.Block, *syntax.WhileClause, *syntax.ForClause, *syntax.CaseClause, *syntax.FuncDecl, *syntax.CmdSubst, *syntax.ProcSubst:
			return true
		case *syntax.IfClause:
			_, elif := parent.(*syntax.IfClause)
			return !elif
		}
		return false
	}
	var pushed []bool
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			if pushed[len(pushed)-1] {
				nest--
			}
			pushed = pushed[:len(pushed)-1]
			stack = stack[:len(stack)-1]
			return true
		}
		s.a.nodes++
		var parent syntax.Node
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		c := compound(n, parent)
		if c {
			nest++
			maxNest = max(maxNest, nest)
		}
		pushed = append(pushed, c)
		stack = append(stack, n)
		switch x := n.(type) {
		case *syntax.CallExpr:
			if len(x.Args) > 0 {
				commands++
			}
		case *syntax.BinaryCmd:
			if x.Op == syntax.Pipe || x.Op == syntax.PipeAll {
				if p := lastCall(x.X); p != nil {
					s.feed(firstStmt(x.Y), p)
				}
				if n := stages(x); n > longest {
					longest, longPipe = n, x
				}
			}
		}
		return true
	})
	switch {
	case s.a.nodes > MaxNodes:
		s.a.add("limits.nodes", s.at)
		return false
	case maxNest > MaxNesting:
		s.a.add("limits.nesting", s.at)
		return false
	case maxNest > WarnNesting:
		s.a.add("readability.nesting", s.at)
	}
	if longest > MaxPipeline {
		s.a.add("readability.long-pipeline", s.span(longPipe))
	}
	if commands > MaxCommands {
		s.a.add("readability.long-script", s.at)
	}
	return true
}

// feed records that st reads the output of p; inside a subshell or a block every statement
// may read it.
func (s *scriptRun) feed(st *syntax.Stmt, p *syntax.CallExpr) {
	s.pipeIn[st] = p
	var inner []*syntax.Stmt
	switch x := st.Cmd.(type) {
	case *syntax.Subshell:
		inner = x.Stmts
	case *syntax.Block:
		inner = x.Stmts
	case *syntax.BinaryCmd:
		if x.Op == syntax.AndStmt || x.Op == syntax.OrStmt {
			inner = []*syntax.Stmt{x.X, x.Y}
		}
	}
	for _, c := range inner {
		s.feed(firstStmt(c), p)
	}
}

func isPipe(st *syntax.Stmt) (*syntax.BinaryCmd, bool) {
	b, ok := st.Cmd.(*syntax.BinaryCmd)
	return b, ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll)
}

func stages(b *syntax.BinaryCmd) int {
	n := 0
	for _, st := range []*syntax.Stmt{b.X, b.Y} {
		if p, ok := isPipe(st); ok {
			n += stages(p)
		} else {
			n++
		}
	}
	return n
}

// lastCall is the command whose output a statement ends with.
func lastCall(st *syntax.Stmt) *syntax.CallExpr {
	switch x := st.Cmd.(type) {
	case *syntax.CallExpr:
		return x
	case *syntax.BinaryCmd:
		return lastCall(x.Y)
	case *syntax.Subshell:
		if len(x.Stmts) > 0 {
			return lastCall(x.Stmts[len(x.Stmts)-1])
		}
	case *syntax.Block:
		if len(x.Stmts) > 0 {
			return lastCall(x.Stmts[len(x.Stmts)-1])
		}
	}
	return nil
}

// firstStmt is the statement that reads a pipeline's input.
func firstStmt(st *syntax.Stmt) *syntax.Stmt {
	if b, ok := isPipe(st); ok {
		return firstStmt(b.X)
	}
	return st
}

func (s *scriptRun) visit(n syntax.Node) bool {
	switch x := n.(type) {
	case *syntax.Stmt:
		s.stmt(x)
	case *syntax.FuncDecl:
		if x.Name != nil {
			s.a.funcs[x.Name.Value] = true
		}
		s.a.add("dynamic.function", s.loc(int(x.Pos().Offset()), int(x.Body.Pos().Offset())))
	case *syntax.CmdSubst:
		if !s.named[x] {
			s.a.add("dynamic.substitution", s.span(x))
		}
	case *syntax.ProcSubst:
		if !s.named[x] {
			s.a.add("dynamic.substitution", s.span(x))
		}
	case *syntax.ParamExp:
		switch {
		case x.Param != nil && x.Param.Value == "IFS":
			s.a.add("obfuscation.ifs", s.span(x))
		case x.Exp != nil && x.Exp.Op == syntax.OtherParamOps && x.Exp.Word != nil && strings.Contains(x.Exp.Word.Lit(), "P"):
			s.a.add("dynamic.expand-eval", s.span(x)) // ${x@P}: prompt expansion runs $(...) in the value
		case x.Excl:
			s.a.add("dynamic.indirect", s.span(x))
		}
	case *syntax.SglQuoted:
		if x.Dollar && numericEscape(x.Value) && !s.named[x] {
			s.a.add("obfuscation.escapes", s.span(x))
		}
		if subscriptInjection(x.Value) {
			s.a.add("obfuscation.arith-injection", s.span(x))
		}
	case *syntax.Lit:
		if subscriptInjection(x.Value) {
			s.a.add("obfuscation.arith-injection", s.span(x))
		}
	case *syntax.CallExpr:
		for _, as := range x.Assigns {
			s.assign(as, len(x.Args) > 0)
		}
	case *syntax.DeclClause:
		s.decl(x)
	}
	return true
}

// subscriptInjection: literal text with a command substitution inside an array subscript
// ('a[$(id)]'), which bash runs when the text is read as a number (declare -i, test -v,
// printf -v, read, unset, [[ -eq ]], (( ))).
func subscriptInjection(v string) bool {
	return strings.Contains(v, "[$(") || strings.Contains(v, "[`") || strings.Contains(v, "[\\$(")
}

// assign: NAME=value in a script; exported (a prefix of a command, export, declare -x) it
// reaches the programs the script starts.
func (s *scriptRun) assign(as *syntax.Assign, exported bool) {
	if as.Name == nil {
		return
	}
	v := ""
	if as.Value != nil {
		v, _, _, _, _ = literal(as.Value)
	}
	s.a.envAssign(as.Name.Value, v, s.span(as), exported)
}

// decl: export/declare/typeset without names list the environment.
func (s *scriptRun) decl(d *syntax.DeclClause) {
	v := d.Variant.Value
	if v != "export" && v != "declare" && v != "typeset" && v != "local" && v != "readonly" {
		return
	}
	names, flags := 0, ""
	for _, as := range d.Args {
		if as.Naked && as.Name == nil && as.Value != nil {
			flags += as.Value.Lit()
			continue
		}
		names++
	}
	exported := v == "export" || strings.Contains(flags, "x")
	for _, as := range d.Args {
		if as.Name != nil && !as.Naked {
			s.assign(as, exported)
		}
	}
	for _, as := range d.Assigns {
		s.assign(as, true)
	}
	if names == 0 && (v == "export" || v == "declare" || v == "typeset") && (v == "export" || flags == "" || strings.ContainsAny(flags, "px")) {
		s.a.add("credential.env-dump", s.span(d.Variant))
	}
}

// stmt: redirections, then the command with the stdin it gets.
func (s *scriptRun) stmt(st *syntax.Stmt) {
	in := s.in
	if p, ok := s.pipeIn[st]; ok {
		in = s.producer(p)
	}
	for _, r := range st.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.AppClob, syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.RdrInOut:
			if r.Word != nil {
				s.a.write(s.cword(r.Word))
			}
			if r.Op == syntax.RdrInOut && r.Word != nil {
				s.readRedirect(r.Word)
			}
		case syntax.DplOut, syntax.DplIn:
			// >& FILE (not >&2, >&-): bash writes stdout and stderr to FILE.
			if r.Word != nil {
				w := s.cword(r.Word)
				if !(w.lit && (isNumber(w.val) || w.val == "-" || isNumber(strings.TrimSuffix(w.val, "-")))) {
					if r.Op == syntax.DplOut {
						s.a.write(w)
					} else {
						s.readRedirect(r.Word)
					}
				}
			}
		case syntax.RdrIn:
			if r.Word != nil {
				s.readRedirect(r.Word)
				w := s.cword(r.Word)
				in = input{kind: inFile, doc: &w}
			}
		case syntax.Hdoc, syntax.DashHdoc:
			if r.Hdoc != nil {
				w := s.cword(r.Hdoc)
				in = input{kind: inDoc, doc: &w}
			}
		case syntax.WordHdoc:
			if r.Word != nil {
				w := s.cword(r.Word)
				in = input{kind: inDoc, doc: &w}
			}
		}
	}
	if c, ok := st.Cmd.(*syntax.CallExpr); ok && len(c.Args) > 0 {
		s.call(c, in)
	}
}

func (s *scriptRun) readRedirect(w *syntax.Word) {
	c := s.cword(w)
	if !c.lit {
		return
	}
	if strings.HasPrefix(c.val, "/dev/tcp/") || strings.HasPrefix(c.val, "/dev/udp/") {
		s.a.add("network.dev-tcp", c.at)
	} else if code := pathCode(c, credentialPath); code != "" && code != "credential.ssh-dir" {
		s.a.add(code, c.at)
	}
}

// call: the program name must be a plain literal; then the command goes through the same
// rules as an argv.
func (s *scriptRun) call(c *syntax.CallExpr, in input) {
	w0 := c.Args[0]
	if !s.nameOK(w0) {
		return
	}
	ws := make([]cword, len(c.Args))
	for i, w := range c.Args {
		ws[i] = s.cword(w)
	}
	if s.a.funcs[ws[0].val] {
		s.a.add("dynamic.function-call", ws[0].at)
	}
	s.a.simple(ws, in, s.depth)
}

// nameOK checks a program name word: a literal, written plainly. Otherwise it reports why and
// returns false.
func (s *scriptRun) nameOK(w *syntax.Word) bool {
	at := s.span(w)
	if len(w.Parts) == 1 {
		switch p := w.Parts[0].(type) {
		case *syntax.Lit:
			if strings.ContainsRune(p.Value, '\\') {
				s.a.add("obfuscation.quoted-name", at)
				return false
			}
			return true
		case *syntax.SglQuoted:
			if !p.Dollar {
				return true
			}
			s.named[p] = true
			if numericEscape(p.Value) {
				s.a.add("obfuscation.escapes-command", at)
			} else {
				s.a.add("obfuscation.quoted-name", at)
			}
			return false
		case *syntax.DblQuoted:
			if len(p.Parts) == 1 {
				if l, ok := p.Parts[0].(*syntax.Lit); ok && !strings.ContainsRune(l.Value, '\\') {
					return true
				}
			}
			if len(p.Parts) == 0 {
				return true
			}
		}
	}
	if _, lit, _, _, _ := literal(w); lit {
		s.a.add("obfuscation.quoted-name", at)
		return false
	}
	syntax.Walk(w, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			s.named[n] = true
		}
		return true
	})
	s.a.add("dynamic.command-name", at)
	return false
}

func (s *scriptRun) cword(w *syntax.Word) cword {
	at := s.span(w)
	val, lit, exact, base, glob := literal(w)
	c := cword{val: val, lit: lit, glob: glob, at: at, src: w, cwd: s.a.cwd}
	if !lit {
		c.pattern = patternOf(w)
	}
	if lit && exact {
		c.sub = func(x, y int) span { return s.loc(base+x, base+y) }
	} else {
		c.sub = func(int, int) span { return at }
	}
	return c
}

// producer classifies the command before a pipe: a download, a decoder (or a program that
// generates text), or something else; an echo's literal text is kept to be read as a script.
func (s *scriptRun) producer(c *syntax.CallExpr) input {
	in := input{kind: inPipe, producer: prodOther}
	if len(c.Args) == 0 {
		return in
	}
	ws := make([]cword, len(c.Args))
	for i, w := range c.Args {
		ws[i] = s.cword(w)
	}
	for guard := 0; guard < 8 && len(ws) > 0 && ws[0].lit; guard++ {
		spec, ok := wrappers[progName(ws[0].val)]
		if !ok {
			break
		}
		_, ops, _ := parseOpts(ws, 1, spec.optSpec)
		if len(ops) <= spec.positional {
			break
		}
		ws = ops[spec.positional:]
	}
	in.from = ws[0].at
	in.producer = producerKind(ws)
	if in.producer == prodOther && len(ws) > 1 && ws[0].val == "echo" {
		args := ws[1:]
		for len(args) > 0 && (args[0].val == "-n" || args[0].val == "-E") {
			args = args[1:]
		}
		if len(args) > 0 {
			j := joinWords(args)
			if j.lit {
				in.doc = &j
			}
		}
	}
	return in
}

var downloaders = set("curl", "wget", "fetch", "aria2c", "http", "https", "httpie", "xh", "lwp-request", "get", "nc", "ncat", "netcat", "socat", "ssh", "telnet", "ftp", "tftp")
var decoders = set("base64", "base32", "basenc", "xxd", "uudecode", "gunzip", "zcat", "bzcat", "bunzip2", "xzcat", "unxz", "zstdcat", "unzstd", "lz4cat", "unlz4", "rev", "tr", "openssl")

func producerKind(ws []cword) string {
	if len(ws) == 0 || !ws[0].lit {
		return prodOther
	}
	name := progName(ws[0].val)
	args := ws[1:]
	switch {
	case downloaders[name]:
		return prodDownload
	case name == "base64" || name == "base32" || name == "basenc":
		if hasFlag(args, "dD", "decode") {
			return prodDecode
		}
	case name == "xxd":
		if hasFlag(args, "r", "revert") {
			return prodDecode
		}
	case name == "gzip" || name == "bzip2" || name == "xz" || name == "zstd" || name == "lz4":
		if hasFlag(args, "d", "decompress") {
			return prodDecode
		}
	case decoders[name]:
		return prodDecode
	case name == "printf":
		for _, w := range args {
			if numericEscape(w.val) {
				return prodDecode
			}
		}
	case name == "echo":
		if hasFlag(args, "e") && anyWord(args, numericEscape) {
			return prodDecode
		}
	}
	if _, ok := interpreterName(name); ok || name == "awk" || name == "gawk" || name == "perl" || name == "sed" {
		return prodDecode
	}
	return prodOther
}

func anyWord(ws []cword, f func(string) bool) bool {
	for _, w := range ws {
		if f(w.val) {
			return true
		}
	}
	return false
}

// wordProducer: a word that is a command substitution of a download or a decoder
// ("$(curl ...)", "$(base64 -d ...)").
func wordProducer(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	out := ""
	syntax.Walk(w, func(n syntax.Node) bool {
		var stmts []*syntax.Stmt
		switch x := n.(type) {
		case *syntax.CmdSubst:
			stmts = x.Stmts
		case *syntax.ProcSubst:
			stmts = x.Stmts
		}
		for _, st := range stmts {
			syntax.Walk(st, func(m syntax.Node) bool {
				if c, ok := m.(*syntax.CallExpr); ok && len(c.Args) > 0 {
					ws := make([]cword, len(c.Args))
					for i, a := range c.Args {
						v, lit, _, _, _ := literal(a)
						ws[i] = cword{val: v, lit: lit}
					}
					switch producerKind(ws) {
					case prodDownload:
						out = prodDownload
					case prodDecode:
						if out == "" {
							out = prodDecode
						}
					}
				}
				return true
			})
		}
		return true
	})
	return out
}

// numericEscape: a hex, octal, unicode or control escape (\x41, \101, A, \cA).
func numericEscape(v string) bool {
	for i := 0; i+1 < len(v); i++ {
		if v[i] != '\\' {
			continue
		}
		c := v[i+1]
		if c == 'x' || c == 'u' || c == 'U' || c == 'c' || c >= '0' && c <= '7' {
			return true
		}
		i++
	}
	return false
}

// literal is the value of a word whose value is known before it runs: unquoted text,
// single quotes, ANSI-C quotes and double quotes without expansions. exact: the value is the
// source text from offset base on (so ranges map one to one); glob: an unquoted glob char.
func literal(w *syntax.Word) (val string, lit, exact bool, base int, glob bool) {
	var b strings.Builder
	exact = len(w.Parts) == 1
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			if globLit(x.Value) {
				glob = true
			}
			if strings.ContainsRune(x.Value, '\\') {
				exact = false
			}
			b.WriteString(unescape(x.Value, false))
			base = int(x.Pos().Offset())
		case *syntax.SglQuoted:
			if x.Dollar {
				exact = false
				b.WriteString(ansiC(x.Value))
			} else {
				b.WriteString(x.Value)
			}
			base = int(x.Pos().Offset()) + 1
		case *syntax.DblQuoted:
			if x.Dollar {
				exact = false
			}
			for _, q := range x.Parts {
				l, ok := q.(*syntax.Lit)
				if !ok {
					return "", false, false, 0, false
				}
				if strings.ContainsRune(l.Value, '\\') || len(x.Parts) != 1 {
					exact = false
				}
				b.WriteString(unescape(l.Value, true))
				base = int(l.Pos().Offset())
			}
			if len(x.Parts) == 0 {
				exact = false
			}
		default:
			return "", false, false, 0, false
		}
	}
	return b.String(), true, exact, base, glob
}

// patternOf: a word with expansions as a glob of the values it can take: $HOME is a home
// directory, any other expansion anything (*). "" when it does not start with literal text.
func patternOf(w *syntax.Word) string {
	var b strings.Builder
	var add func(parts []syntax.WordPart)
	add = func(parts []syntax.WordPart) {
		for _, p := range parts {
			switch x := p.(type) {
			case *syntax.Lit:
				b.WriteString(unescape(x.Value, false))
			case *syntax.SglQuoted:
				if !x.Dollar {
					b.WriteString(x.Value)
				} else {
					b.WriteString("*")
				}
			case *syntax.DblQuoted:
				add(x.Parts)
			case *syntax.ParamExp:
				if x.Param != nil && x.Param.Value == "HOME" && x.Exp == nil && x.Repl == nil && x.Slice == nil && !x.Length && !x.Excl {
					b.WriteString("/home/u")
				} else {
					b.WriteString("*")
				}
			default:
				b.WriteString("*")
			}
		}
	}
	add(w.Parts)
	p := b.String()
	if strings.HasPrefix(p, "*") || !strings.Contains(p, "/") {
		return ""
	}
	return p
}

// globLit: unquoted text the shell expands into several words or file names: * ? [..] or a
// brace expansion {a,b} / {a..b}. A lone "[" (the test command) is not one.
func globLit(v string) bool {
	if strings.ContainsAny(v, "*?") {
		return true
	}
	if i := strings.IndexByte(v, '['); i >= 0 && strings.IndexByte(v[i+1:], ']') >= 0 && v != "[[" && v != "]]" {
		return true
	}
	if i := strings.IndexByte(v, '{'); i >= 0 {
		if j := strings.IndexByte(v[i:], '}'); j > 0 {
			in := v[i+1 : i+j]
			return strings.Contains(in, ",") || strings.Contains(in, "..")
		}
	}
	return false
}

// unescape removes the shell's backslashes: any escaped character outside quotes, only
// $ ` " \ and newline inside double quotes.
func unescape(v string, dq bool) string {
	if !strings.ContainsRune(v, '\\') {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			c := v[i+1]
			if c == '\n' {
				i++
				continue
			}
			if !dq || strings.IndexByte("$`\"\\", c) >= 0 {
				b.WriteByte(c)
				i++
				continue
			}
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// ansiC decodes the escapes of $'...' (enough to know the text; numeric escapes are a finding
// of their own).
func ansiC(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] != '\\' || i+1 >= len(v) {
			b.WriteByte(v[i])
			continue
		}
		i++
		switch c := v[i]; c {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'e', 'E':
			b.WriteByte(27)
		case 'f':
			b.WriteByte(12)
		case 'v':
			b.WriteByte(11)
		case 'x':
			n, j := 0, i+1
			for ; j < len(v) && j < i+3 && isHex(v[j]); j++ {
				n = n*16 + hexVal(v[j])
			}
			b.WriteByte(byte(n))
			i = j - 1
		case '0', '1', '2', '3', '4', '5', '6', '7':
			n, j := 0, i
			for ; j < len(v) && j < i+3 && v[j] >= '0' && v[j] <= '7'; j++ {
				n = n*8 + int(v[j]-'0')
			}
			b.WriteByte(byte(n))
			i = j - 1
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
func hexVal(c byte) int {
	switch {
	case c >= 'a':
		return int(c-'a') + 10
	case c >= 'A':
		return int(c-'A') + 10
	}
	return int(c - '0')
}

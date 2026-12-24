package cmdcheck

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// shell: sh/bash/... with -c SCRIPT, a script file, or a script on stdin. dyn: arguments are
// appended when it runs (xargs), so a missing script word is computed.
func (a *analyzer) shell(name string, ws []cword, in input, depth int, dyn bool) {
	args := ws[1:]
	if otherShells[name] {
		if len(args) == 0 && in.kind == inNone {
			return
		}
		a.add("script.unsupported-shell", ws[0].at)
		return
	}
	lang := syntax.LangBash
	switch name {
	case "ksh", "ksh93", "mksh", "pdksh", "oksh", "loksh", "lksh":
		lang = syntax.LangMirBSDKorn
	}
	hasC, hasS := false, false
	i := 0
	for i < len(args) {
		w := args[i]
		v := w.val
		if !w.lit || v == "-" || len(v) < 2 || v[0] != '-' && v[0] != '+' {
			break
		}
		i++
		if v == "--" {
			break
		}
		if strings.HasPrefix(v, "--") {
			if v == "--rcfile" || v == "--init-file" {
				if i < len(args) {
					a.scriptFile(args[i], input{}, lang, depth+1, true)
				}
				i++
			}
			continue
		}
		// A cluster: -c, -s, and -o/-O (each takes the next word as its value, in order).
		for _, c := range v[1:] {
			switch c {
			case 'c':
				hasC = hasC || v[0] == '-'
			case 's':
				hasS = hasS || v[0] == '-'
			case 'o', 'O':
				i++
			}
		}
	}
	switch {
	case hasC:
		switch {
		case i < len(args) && dyn && strings.Contains(args[i].val, "{}"):
			a.add("dynamic.script", args[i].at)
		case i < len(args):
			a.scriptWord(args[i], lang, in, depth+1)
		case dyn:
			a.add("dynamic.script", ws[0].at) // xargs sh -c: the script is its input
		}
	case i < len(args) && !hasS && args[i].val != "-":
		a.scriptFile(args[i], in, lang, depth+1, true)
	case dyn && !hasS:
		a.add("dynamic.script", ws[0].at) // xargs bash: a script file named by its input
	default:
		a.stdinScript(in, lang, depth+1, ws[0].at)
	}
}

// interpreters: the options that hold inline code, the options that take a value, and the
// ones that name a module instead of a program.
type interpSpec struct {
	code   []string
	module []string
	opts   optSpec
}

var interpreters = map[string]interpSpec{
	"python":    {code: []string{"c"}, module: []string{"m"}, opts: optSpec{short: "cmWXQ"}},
	"pypy":      {code: []string{"c"}, module: []string{"m"}, opts: optSpec{short: "cmWXQ"}},
	"perl":      {code: []string{"e", "E"}, opts: optSpec{short: "eEIMmCdDx"}},
	"ruby":      {code: []string{"e"}, opts: optSpec{short: "eIrCEFKTxW"}},
	"node":      {code: []string{"e", "p", "eval", "print"}, opts: optSpec{short: "epr", long: []string{"eval", "print", "require", "import", "loader", "input-type", "experimental-loader"}}},
	"nodejs":    {code: []string{"e", "p", "eval", "print"}, opts: optSpec{short: "epr", long: []string{"eval", "print", "require", "import", "loader", "input-type"}}},
	"bun":       {code: []string{"e", "p", "eval", "print"}, opts: optSpec{short: "epr", long: []string{"eval", "print", "preload", "cwd"}}},
	"deno":      {code: []string{"eval"}},
	"php":       {code: []string{"r", "B", "R", "E"}, opts: optSpec{short: "rBREfdcz"}},
	"lua":       {code: []string{"e"}, opts: optSpec{short: "el"}},
	"luajit":    {code: []string{"e"}, opts: optSpec{short: "elbj"}},
	"osascript": {code: []string{"e"}, opts: optSpec{short: "els"}},
	"rscript":   {code: []string{"e"}, opts: optSpec{short: "e"}},
	"julia":     {code: []string{"e", "E", "eval", "print"}, opts: optSpec{short: "eEpLJCOtH", long: []string{"eval", "print", "load", "project", "threads"}}},
	"groovy":    {code: []string{"e"}, opts: optSpec{short: "ecp"}},
	"tclsh":     {},
	"jshell":    {},
	"irb":       {},
	"ipython":   {code: []string{"c"}, module: []string{"m"}, opts: optSpec{short: "cm"}},
}

// interpreterName: a script interpreter, also with a version or build suffix (python3.12,
// perl5.36, python3.11-dbg).
func interpreterName(name string) (string, bool) {
	name = stem(name)
	if _, ok := interpreters[name]; ok {
		return name, true
	}
	base := strings.TrimRight(name, "0123456789.")
	if _, ok := interpreters[base]; ok && base != name {
		return base, true
	}
	return "", false
}

// interpreter: python -c CODE, perl -e CODE, node -e CODE ... a script file, or a program on
// stdin. awk is its own case: its stdin is data.
func (a *analyzer) interpreter(name string, ws []cword, in input, depth int) bool {
	switch name {
	case "awk", "gawk", "mawk", "nawk", "busybox-awk":
		a.awk(ws)
		return true
	case "deno":
		if len(ws) > 2 && ws[1].val == "eval" {
			a.code(ws[2])
			return true
		}
		if len(ws) > 2 && ws[1].val == "run" {
			a.scriptFile(ws[len(ws)-1], in, 0, depth, false)
			return true
		}
		return true
	}
	base, ok := interpreterName(name)
	if !ok {
		return false
	}
	spec := interpreters[base]
	opts, ops, _ := parseOpts(ws, 1, spec.opts)
	for _, o := range opts {
		if slices.Contains(spec.code, o.name) {
			if o.val != nil {
				a.code(*o.val)
			}
			return true
		}
		if slices.Contains(spec.module, o.name) {
			return true
		}
	}
	if len(ops) > 0 && ops[0].val != "-" {
		a.scriptFile(ops[0], in, 0, depth, false)
		return true
	}
	a.stdinCode(in, ws[0].at)
	return true
}

// code: inline program text for an interpreter.
func (a *analyzer) code(w cword) {
	if !w.lit {
		a.dynScript(w, "dynamic.script")
		return
	}
	if decodeExecText(w.val) {
		a.add("obfuscation.decode-exec", w.at)
		return
	}
	a.add("script.interpreter-code", w.at)
}

// awk: a program that runs commands (system(), a pipe to or from a command) is interpreter
// code; a program file cannot be shown.
func (a *analyzer) awk(ws []cword) {
	opts, ops, _ := parseOpts(ws, 1, optSpec{short: "fvFeEil", long: []string{"file", "assign", "field-separator", "source", "exec", "include", "load"}})
	if f := value(opts, "f", "file", "E", "exec", "i", "include"); f != nil {
		a.scriptFile(*f, input{}, 0, 0, false)
		return
	}
	if value(opts, "l", "load") != nil {
		a.add("dynamic.load-code", ws[0].at)
	}
	progs := []cword{}
	if s := value(opts, "e", "source"); s != nil {
		progs = append(progs, *s)
	} else if len(ops) > 0 {
		progs = append(progs, ops[0])
	}
	for _, p := range progs {
		if !p.lit {
			a.dynScript(p, "dynamic.script")
			continue
		}
		l := strings.ToLower(p.val)
		if strings.Contains(l, "system(") || strings.Contains(l, "|&") || strings.Contains(l, "| getline") || strings.Contains(l, "|getline") ||
			strings.Contains(l, "print >") || strings.Contains(l, "printf >") || strings.Contains(l, "\" | ") || strings.Contains(l, "print |") || strings.Contains(l, "printf |") {
			a.add("script.interpreter-code", p.at)
		}
	}
}

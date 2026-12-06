package cmdcheck

import (
	"path"
	"slices"
	"strings"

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
	glob bool                // an unquoted glob character the shell expands (scripts only)
	at   span                // the whole word
	sub  func(s, e int) span // a byte range of val as a span (the whole word when not exact)
	src  *syntax.Word        // the parsed word (scripts only)
}

func argvWord(i int, w string) cword {
	return cword{val: w, lit: true, at: span{i, 0, len(w)}, sub: func(s, e int) span { return span{i, s, e} }}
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

var posixShells = set("sh", "bash", "dash", "ash", "zsh", "ksh", "ksh93", "mksh", "pdksh", "oksh", "loksh", "rbash", "rzsh", "yash", "posh", "lksh")
var otherShells = set("fish", "csh", "tcsh", "nu", "elvish", "xonsh", "pwsh", "powershell", "rc", "es", "ion", "oil", "osh", "ysh", "murex")

// interpreters with an option that takes inline code, and that option.
var codeOptions = map[string][]string{
	"python": {"-c"}, "python2": {"-c"}, "python3": {"-c"}, "pypy": {"-c"}, "pypy3": {"-c"},
	"perl": {"-e", "-E"}, "perl5": {"-e", "-E"}, "ruby": {"-e"}, "node": {"-e", "--eval", "-p", "--print"}, "nodejs": {"-e", "--eval", "-p", "--print"},
	"bun": {"-e", "--eval", "-p", "--print"}, "deno": {"eval"}, "php": {"-r"}, "lua": {"-e"}, "luajit": {"-e"}, "osascript": {"-e"},
	"tclsh": {}, "rscript": {"-e"}, "julia": {"-e"}, "pwsh": {"-c", "-command"}, "jshell": {}, "groovy": {"-e"},
}

func set(l ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range l {
		m[x] = true
	}
	return m
}

// interpreterName: a script interpreter, also with a version suffix (python3.12, perl5.36).
func interpreterName(name string) (string, bool) {
	if _, ok := codeOptions[name]; ok {
		return name, true
	}
	base := strings.TrimRight(name, "0123456789.")
	if _, ok := codeOptions[base]; ok && base != name {
		return base, true
	}
	return "", false
}

// simple analyses one command: its words (literal or not) and where its stdin comes from.
// Wrappers (sudo, env, timeout, ...) are looked through; shells have their script read;
// then the program's own rules apply.
func (a *analyzer) simple(ws []cword, in input, depth int) {
	dyn := false // arguments are appended when the command runs (xargs, find -exec)
	for guard := 0; guard < 16 && len(ws) > 0; guard++ {
		w0 := ws[0]
		if !w0.lit {
			a.add("dynamic.command-name", w0.at)
			return
		}
		name := progName(w0.val)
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

// wrapSpec describes a program that runs another: its short options that take a value, its
// long options that take one (without "="), and the positional arguments before the command.
type wrapSpec struct {
	short      string
	long       []string
	positional int
	assigns    bool // NAME=value words (env)
}

var wrappers = map[string]wrapSpec{
	"sudo":        {short: "CDghpRrtTUu", long: []string{"close-from", "chdir", "group", "host", "prompt", "chroot", "role", "type", "command-timeout", "other-user", "user"}},
	"doas":        {short: "uC"},
	"env":         {short: "uC", long: []string{"unset", "chdir"}, assigns: true},
	"nice":        {short: "n", long: []string{"adjustment"}},
	"ionice":      {short: "cnpPu", long: []string{"class", "classdata", "pid", "pgid", "uid"}},
	"nohup":       {},
	"timeout":     {short: "sk", long: []string{"signal", "kill-after"}, positional: 1},
	"stdbuf":      {short: "ioe", long: []string{"input", "output", "error"}},
	"setsid":      {},
	"chrt":        {short: "TPD", long: []string{"sched-runtime", "sched-period", "sched-deadline"}, positional: 1},
	"taskset":     {positional: 1},
	"time":        {short: "fo", long: []string{"format", "output"}},
	"strace":      {short: "abeEIoOpPsSuUX", long: []string{"output", "pid", "user", "trace-path", "signal", "status"}},
	"ltrace":      {short: "abeEnoOpsuxXAD", long: []string{"output", "align", "indent"}},
	"valgrind":    {},
	"chroot":      {long: []string{"userspec", "groups"}, positional: 1},
	"unshare":     {short: "S", long: []string{"setuid", "setgid", "wd", "root", "propagation"}},
	"nsenter":     {short: "tSGwr", long: []string{"target", "setuid", "setgid", "wd", "root"}},
	"systemd-run": {short: "pEHMu", long: []string{"property", "setenv", "host", "machine", "unit", "description", "slice", "uid", "gid", "nice", "working-directory", "on-active", "on-boot", "on-startup", "on-unit-active", "on-unit-inactive", "on-calendar", "timer-property", "path-property", "socket-property", "service-type", "expand-environment"}},
	"cgexec":      {short: "g"},
	"numactl":     {short: "CmNpPi"},
	"exec":        {short: "a"},
	"command":     {},
	"builtin":     {},
	"xargs":       {short: "adEILnPs", long: []string{"arg-file", "delimiter", "eof", "max-lines", "max-args", "max-procs", "max-chars", "process-slot-var"}},
	"flock":       {short: "wE", long: []string{"timeout", "conflict-exit-code"}, positional: 1},
	"runuser":     {short: "ugGs", long: []string{"user", "group", "supp-group", "shell"}},
	"busybox":     {},
	"toybox":      {},
	"caffeinate":  {short: "tw"},
}

// skipOptions returns the index of the first word after the options (and NAME=value words)
// of a wrapper, starting at i, and whether a word in between was one of the named flags.
func skipOptions(ws []cword, i int, w wrapSpec) int {
	for i < len(ws) {
		v := ws[i].val
		if !ws[i].lit {
			return i
		}
		if v == "--" {
			return i + 1 + w.positional
		}
		if w.assigns && isAssign(v) {
			i++
			continue
		}
		if len(v) < 2 || (v[0] != '-' && v[0] != '+') {
			break
		}
		i++
		if strings.HasPrefix(v, "--") {
			n, _, eq := strings.Cut(v[2:], "=")
			if !eq && slices.Contains(w.long, n) {
				i++
			}
			continue
		}
		for j := 1; j < len(v); j++ {
			if strings.IndexByte(w.short, v[j]) >= 0 {
				if j == len(v)-1 {
					i++
				}
				break
			}
		}
	}
	return i + w.positional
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

// hasFlag reports whether the options (words up to "--" or the first non-option) carry one of
// the given short letters (in a cluster) or long names.
func hasFlag(ws []cword, letters string, long ...string) bool {
	for _, w := range ws {
		v := w.val
		if v == "--" || !w.lit {
			return false
		}
		if strings.HasPrefix(v, "--") {
			n, _, _ := strings.Cut(v[2:], "=")
			if slices.Contains(long, n) {
				return true
			}
			continue
		}
		if len(v) > 1 && v[0] == '-' && strings.ContainsAny(v[1:], letters) && letters != "" {
			return true
		}
	}
	return false
}

// unwrap looks through a program that runs another one. It returns the inner command, or
// done when it analysed everything itself (a shell string: su -c, ssh, watch), or neither
// when name is not a wrapper (or wraps no command).
func (a *analyzer) unwrap(name string, ws []cword, in input, depth int, dyn *bool) (inner []cword, done bool) {
	args := ws[1:]
	switch name {
	case "env":
		i := skipOptions(ws, 1, wrappers[name])
		for _, w := range ws[1:min(i, len(ws))] {
			// env's own options only: -S STRING, -vS..., --split-string=...
			if w.lit && !strings.HasPrefix(w.val, "--") && strings.HasPrefix(w.val, "-") && strings.ContainsRune(w.val, 'S') || strings.HasPrefix(w.val, "--split-string") {
				a.add("dynamic.env-split", w.at)
				return nil, true
			}
		}
		if i >= len(ws) {
			a.add("credential.env-dump", ws[0].at)
			return nil, true
		}
		return ws[i:], false
	case "su":
		return nil, a.su(ws, in, depth)
	case "runuser":
		if hasFlag(args, "c", "command") || hasFlag(args, "l", "login") && !hasFlag(args, "u", "user") {
			return nil, a.su(ws, in, depth)
		}
	case "sudo":
		if i := skipOptions(ws, 1, wrappers[name]); i >= len(ws) {
			if hasFlag(args, "si", "shell", "login") {
				a.stdinScript(in, syntax.LangBash, depth+1, ws[0].at)
			}
			return nil, true
		}
	case "flock":
		if c := optionValue(args, "c", "command"); c != nil {
			a.scriptWord(*c, syntax.LangBash, in, depth+1)
			return nil, true
		}
		if len(args) > 0 && isNumber(args[len(args)-1].val) && len(args) == 1 {
			return nil, true
		}
	case "script":
		if c := optionValue(args, "c", "command"); c != nil {
			a.scriptWord(*c, syntax.LangBash, in, depth+1)
		}
		return nil, true
	case "watch":
		i := skipOptions(ws, 1, wrapSpec{short: "nq", long: []string{"interval", "equexit"}})
		if i >= len(ws) {
			return nil, true
		}
		if hasFlag(args, "x", "exec") {
			return ws[i:], false
		}
		a.scriptWord(joinWords(ws[i:]), syntax.LangBash, input{}, depth+1)
		return nil, true
	case "ssh":
		a.ssh(ws, in, depth)
		return nil, true
	case "docker", "podman", "nerdctl":
		return a.container(ws)
	case "kubectl", "oc":
		for i, w := range args {
			if w.lit && w.val == "--" && slices.ContainsFunc(args[:i], func(x cword) bool { return x.val == "exec" }) && i+1 < len(args) {
				return args[i+1:], false
			}
		}
		return nil, false
	case "find":
		a.find(ws, depth)
		return nil, true
	case "busybox", "toybox":
		if len(args) > 0 && args[0].lit && !strings.HasPrefix(args[0].val, "-") {
			return args, false
		}
		return nil, false
	case "command":
		if hasFlag(args, "vV") {
			return nil, true
		}
	case "xargs":
		*dyn = true
	}
	spec, ok := wrappers[name]
	if !ok {
		return nil, false
	}
	i := skipOptions(ws, 1, spec)
	if i >= len(ws) {
		return nil, false
	}
	return ws[i:], false
}

// optionValue finds -c VALUE, -cVALUE, --command=VALUE or --command VALUE.
func optionValue(ws []cword, letter string, long string) *cword {
	for i, w := range ws {
		if !w.lit {
			continue
		}
		v := w.val
		switch {
		case v == "-"+letter || v == "--"+long:
			if i+1 < len(ws) {
				return &ws[i+1]
			}
			return nil
		case strings.HasPrefix(v, "--"+long+"="):
			c := w
			n := len("--" + long + "=")
			c.val = v[n:]
			sub := w.sub
			c.sub = func(s, e int) span { return sub(s+n, e+n) }
			return &c
		case len(v) > 2 && v[0] == '-' && v[1] != '-' && strings.HasSuffix(v, letter):
			if i+1 < len(ws) {
				return &ws[i+1]
			}
		}
	}
	return nil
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

// su -c CMD: the command is a shell string. Without -c, a login shell reads stdin.
func (a *analyzer) su(ws []cword, in input, depth int) bool {
	args := ws[1:]
	if c := optionValue(args, "c", "command"); c != nil {
		a.scriptWord(*c, syntax.LangBash, in, depth+1)
		return true
	}
	a.stdinScript(in, syntax.LangBash, depth+1, ws[0].at)
	return true
}

// ssh [options] HOST [COMMAND...]: the remote login shell runs COMMAND joined by spaces, or
// reads its stdin when there is none.
func (a *analyzer) ssh(ws []cword, in input, depth int) {
	i := skipOptions(ws, 1, wrapSpec{short: "BbcDEeFIiJLlmOoPpQRSWw"})
	if i >= len(ws) {
		return
	}
	a.host(ws[i], true)
	if i+1 < len(ws) {
		a.scriptWord(joinWords(ws[i+1:]), syntax.LangBash, in, depth+1)
		return
	}
	a.stdinScript(in, syntax.LangBash, depth+1, ws[0].at)
}

var containerValueOpts = []string{"e", "env", "env-file", "v", "volume", "p", "publish", "name", "w", "workdir", "u", "user", "entrypoint", "network", "net",
	"l", "label", "mount", "h", "hostname", "add-host", "cap-add", "cap-drop", "device", "pid", "ipc", "uts", "userns", "restart", "m", "memory", "cpus",
	"platform", "pull", "log-driver", "log-opt", "tmpfs", "security-opt", "ulimit", "gpus", "runtime", "stop-signal", "a", "attach", "cidfile", "dns",
	"detach-keys", "H", "host", "context", "config", "log-level", "c", "group-add", "expose", "label-file", "link", "volumes-from", "ip", "mac-address",
	"health-cmd", "shm-size", "cgroupns", "cgroup-parent", "index", "pod"}

// container: docker/podman exec|run ... then the command inside, after checking for flags
// that hand the container the host (privileged, host namespaces, the host's root mounted).
func (a *analyzer) container(ws []cword) ([]cword, bool) {
	i := 1
	skip := func() {
		for i < len(ws) && ws[i].lit && strings.HasPrefix(ws[i].val, "-") && ws[i].val != "-" {
			v := ws[i].val
			a.containerFlag(ws, i)
			i++
			if v == "--" {
				return
			}
			n, _, eq := strings.Cut(strings.TrimLeft(v, "-"), "=")
			if !eq && slices.Contains(containerValueOpts, n) && (strings.HasPrefix(v, "--") || len(v) == 2) {
				i++
			}
		}
	}
	skip()
	if i >= len(ws) || !ws[i].lit {
		return nil, false
	}
	sub := ws[i].val
	i++
	if sub == "compose" || sub == "container" {
		skip()
		if i >= len(ws) || !ws[i].lit {
			return nil, false
		}
		sub = ws[i].val
		i++
	}
	if sub != "exec" && sub != "run" && sub != "create" {
		return nil, false
	}
	skip()
	i++ // the container, service or image
	if i >= len(ws) {
		return nil, true
	}
	return ws[i:], false
}

func (a *analyzer) containerFlag(ws []cword, i int) {
	v := ws[i].val
	next := ""
	if i+1 < len(ws) {
		next = ws[i+1].val
	}
	val := next
	if _, x, ok := strings.Cut(v, "="); ok {
		val = x
	}
	k, _, _ := strings.Cut(strings.TrimLeft(v, "-"), "=")
	switch {
	case k == "privileged":
		a.add("privilege.container", ws[i].at)
	case (k == "pid" || k == "userns" || k == "uts" || k == "ipc" || k == "cgroupns") && val == "host":
		a.add("privilege.container", ws[i].at)
	case k == "cap-add" && (strings.EqualFold(val, "all") || strings.EqualFold(val, "sys_admin") || strings.EqualFold(val, "cap_sys_admin")):
		a.add("privilege.container", ws[i].at)
	case k == "security-opt" && strings.Contains(val, "unconfined"):
		a.add("privilege.container", ws[i].at)
	case k == "v" || k == "volume" || k == "mount":
		src, _, _ := strings.Cut(val, ":")
		if strings.HasPrefix(val, "type=") {
			for _, f := range strings.Split(val, ",") {
				if x, ok := strings.CutPrefix(f, "source="); ok {
					src = x
				} else if x, ok := strings.CutPrefix(f, "src="); ok {
					src = x
				}
			}
		}
		c := path.Clean(src)
		if c == "/" || c == "/etc" || c == "/root" || c == "/var/run/docker.sock" || c == "/run/docker.sock" || c == "/proc" || c == "/sys" || c == "/dev" || c == "/boot" {
			a.add("privilege.container", ws[i].at)
		}
	}
}

// find: -delete at a broad or system path, and the commands of -exec/-ok (with the found
// paths appended when it runs).
func (a *analyzer) find(ws []cword, depth int) {
	var starts []cword
	i := 1
	for i < len(ws) && !(ws[i].lit && (strings.HasPrefix(ws[i].val, "-") || ws[i].val == "(" || ws[i].val == "!")) {
		starts = append(starts, ws[i])
		i++
	}
	for ; i < len(ws); i++ {
		v := ws[i].val
		switch v {
		case "-delete":
			high := false
			for _, s := range starts {
				if !s.lit || broadPath(s.val) || rootDir(s.val) {
					high = true
				}
			}
			if high {
				a.add("destructive.find-delete", ws[i].at)
			} else {
				a.add("destructive.find-delete-local", ws[i].at)
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			j := i + 1
			for j < len(ws) && !(ws[j].lit && (ws[j].val == ";" || ws[j].val == "+")) {
				j++
			}
			if j > i+1 {
				dyn := true
				cmd := ws[i+1 : j]
				if cmd[0].lit {
					if inner, done := a.unwrap(progName(cmd[0].val), cmd, input{}, depth, &dyn); done {
						i = j
						continue
					} else if inner != nil {
						a.simple(inner, input{}, depth)
						i = j
						continue
					}
				}
				a.simpleDyn(cmd, depth)
			}
			i = j
		}
	}
}

// simpleDyn analyses a command whose arguments are completed when it runs.
func (a *analyzer) simpleDyn(ws []cword, depth int) {
	if len(ws) == 0 {
		return
	}
	if !ws[0].lit {
		a.add("dynamic.command-name", ws[0].at)
		return
	}
	a.program(progName(ws[0].val), ws, input{}, depth, true)
}

// shell: sh/bash/... with -c SCRIPT, a script file, or a script on stdin.
func (a *analyzer) shell(name string, ws []cword, in input, depth int) {
	args := ws[1:]
	if otherShells[name] {
		if hasFlag(args, "cC", "command") || in.kind != inNone || slices.ContainsFunc(args, func(w cword) bool { return strings.EqualFold(w.val, "-command") }) {
			a.add("script.unsupported-shell", ws[0].at)
		} else if len(args) > 0 {
			a.add("script.file", args[len(args)-1].at)
		}
		return
	}
	lang := syntax.LangBash
	switch name {
	case "zsh", "rzsh":
		lang = syntax.LangZsh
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
				i++
			}
			continue
		}
		if v == "-o" || v == "+o" || v == "-O" || v == "+O" {
			i++
			continue
		}
		hasC = hasC || strings.ContainsRune(v[1:], 'c') && v[0] == '-'
		hasS = hasS || strings.ContainsRune(v[1:], 's') && v[0] == '-'
	}
	switch {
	case hasC:
		if i < len(args) {
			a.scriptWord(args[i], lang, in, depth+1)
		}
	case i < len(args) && !hasS && args[i].val != "-":
		if args[i].lit {
			a.add("script.file", args[i].at)
		} else {
			a.dynScript(args[i], "dynamic.script")
		}
	default:
		a.stdinScript(in, lang, depth+1, ws[0].at)
	}
}

// scriptWord reads a script given as a word (sh -c WORD).
func (a *analyzer) scriptWord(w cword, lang syntax.LangVariant, in input, depth int) {
	if !w.lit {
		a.dynScript(w, "dynamic.script")
		return
	}
	a.script(w.val, func(s, e int) span { return w.sub(s, e) }, lang, in, depth, w.at)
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
			a.add("script.file", in.doc.at)
		}
	}
}

// interpreter: python -c CODE, perl -e CODE, node -e CODE ... or a program on stdin.
func (a *analyzer) interpreter(name string, ws []cword, in input) bool {
	base, ok := interpreterName(name)
	if !ok {
		return false
	}
	opts := codeOptions[base]
	args := ws[1:]
	for i, w := range args {
		if !w.lit {
			continue
		}
		v := w.val
		if v == "-m" {
			return true // a module by name
		}
		hit := slices.Contains(opts, v)
		// perl -ne CODE, python -Bc CODE: a cluster ending in the code letter.
		if !hit && len(v) > 2 && v[0] == '-' && v[1] != '-' {
			for _, o := range opts {
				if len(o) == 2 && o[0] == '-' && strings.HasSuffix(v, o[1:]) {
					hit = true
				}
			}
		}
		if hit && i+1 < len(args) {
			a.code(args[i+1])
			return true
		}
		if !strings.HasPrefix(v, "-") {
			a.add("script.file", w.at)
			return true
		}
	}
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
			a.add("dynamic.pipe-to-shell", ws[0].at)
		}
	case inDoc:
		if in.doc != nil {
			a.add("dynamic.heredoc-interpreter", in.doc.at)
		}
	case inFile:
		if in.doc != nil {
			a.add("script.file", in.doc.at)
		}
	}
	return true
}

// code: inline program text for an interpreter.
func (a *analyzer) code(w cword) {
	if !w.lit {
		a.add("dynamic.script", w.at)
		return
	}
	if decodeExecText(w.val) {
		a.add("obfuscation.decode-exec", w.at)
		return
	}
	a.add("script.interpreter-code", w.at)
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

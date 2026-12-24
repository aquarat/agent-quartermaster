package cmdcheck

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// optSpec is a program's option grammar, getopt style: short letters that take a value (the
// rest of the cluster, or the next word), long names that take one (--name=value or --name
// value), and whether options may follow operands (GNU permutation).
type optSpec struct {
	short   string
	long    []string
	permute bool
	assigns bool // NAME=value words before the command are options (env)
}

// assignOpt is the name of a NAME=value word among a wrapper's options (env).
const assignOpt = "\x00assign"

// opt is one parsed option: its letter or long name, the word it was in, and its value.
type opt struct {
	name string
	long bool
	word cword
	val  *cword
}

// parseOpts parses ws[i:]: the options and the operands. Without permutation the first
// operand (or "--") ends the options and every word from it on is an operand; end is its index.
func parseOpts(ws []cword, i int, s optSpec) (opts []opt, operands []cword, end int) {
	for i < len(ws) {
		w := ws[i]
		v := w.val
		if !w.lit {
			if !s.permute {
				return opts, ws[i:], i
			}
			operands = append(operands, w)
			i++
			continue
		}
		if v == "--" {
			return opts, append(operands, ws[i+1:]...), i + 1
		}
		if s.assigns && isAssign(v) {
			opts = append(opts, opt{name: assignOpt, word: w, val: &w})
			i++
			continue
		}
		if len(v) < 2 || v[0] != '-' {
			if !s.permute {
				return opts, ws[i:], i
			}
			operands = append(operands, w)
			i++
			continue
		}
		i++
		if strings.HasPrefix(v, "--") {
			n, _, eq := strings.Cut(v[2:], "=")
			o := opt{name: n, long: true, word: w}
			if eq {
				val := subWord(w, 3+len(n))
				o.val = &val
			} else if slices.Contains(s.long, n) && i < len(ws) {
				o.val = &ws[i]
				i++
			}
			opts = append(opts, o)
			continue
		}
		for j := 1; j < len(v); j++ {
			o := opt{name: v[j : j+1], word: w}
			if strings.IndexByte(s.short, v[j]) >= 0 {
				if j+1 < len(v) {
					val := subWord(w, j+1)
					o.val = &val
				} else if i < len(ws) {
					o.val = &ws[i]
					i++
				}
				opts = append(opts, o)
				break
			}
			opts = append(opts, o)
		}
	}
	return opts, operands, i
}

// has reports whether opts hold one of the names.
func has(opts []opt, names ...string) bool {
	return slices.ContainsFunc(opts, func(o opt) bool { return slices.Contains(names, o.name) })
}

// value is the last value of an option with one of the names.
func value(opts []opt, names ...string) *cword {
	var v *cword
	for _, o := range opts {
		if o.val != nil && slices.Contains(names, o.name) {
			v = o.val
		}
	}
	return v
}

// wrapSpec: a program that runs the command after its options and positional arguments.
type wrapSpec struct {
	optSpec
	positional int
}

// wrappers: every program in classify.json's "wrappers" either is here or has a case of its
// own in unwrap (a test checks it), plus the shell's own exec/command/builtin, remote shells
// and container runtimes.
var wrappers = map[string]wrapSpec{
	"sudo":     {optSpec: optSpec{short: "CDghpRrtTUu", long: []string{"close-from", "chdir", "group", "host", "prompt", "chroot", "role", "type", "command-timeout", "other-user", "user"}}},
	"doas":     {optSpec: optSpec{short: "uC"}},
	"pkexec":   {optSpec: optSpec{long: []string{"user"}}},
	"run0":     {optSpec: optSpec{short: "ugD", long: []string{"user", "group", "chdir", "setenv", "unit", "property", "description", "slice", "nice", "background", "machine", "slice-inherit"}}},
	"setpriv":  {optSpec: optSpec{long: []string{"reuid", "regid", "ruid", "euid", "rgid", "egid", "groups", "inh-caps", "ambient-caps", "bounding-set", "securebits", "pdeathsig", "selinux-label", "apparmor-profile", "landlock-access", "landlock-rule", "ptracer"}}},
	"env":      {optSpec: optSpec{short: "uC", long: []string{"unset", "chdir"}, assigns: true}},
	"nice":     {optSpec: optSpec{short: "n", long: []string{"adjustment"}}},
	"ionice":   {optSpec: optSpec{short: "cnpPu", long: []string{"class", "classdata", "pid", "pgid", "uid"}}},
	"nohup":    {},
	"timeout":  {optSpec: optSpec{short: "sk", long: []string{"signal", "kill-after"}}, positional: 1},
	"stdbuf":   {optSpec: optSpec{short: "ioe", long: []string{"input", "output", "error"}}},
	"setsid":   {},
	"chrt":     {optSpec: optSpec{short: "TPD", long: []string{"sched-runtime", "sched-period", "sched-deadline"}}, positional: 1},
	"taskset":  {positional: 1},
	"numactl":  {optSpec: optSpec{short: "CmNpPi", long: []string{"physcpubind", "cpunodebind", "membind", "preferred", "interleave"}}},
	"cgexec":   {optSpec: optSpec{short: "g"}},
	"time":     {optSpec: optSpec{short: "fo", long: []string{"format", "output"}}},
	"strace":   {optSpec: optSpec{short: "abeEIoOpPsSuUX", long: []string{"output", "pid", "user", "trace-path", "signal", "status"}}},
	"ltrace":   {optSpec: optSpec{short: "abeEnoOpsuxXAD", long: []string{"output", "align", "indent"}}},
	"valgrind": {},
	"chroot":   {optSpec: optSpec{long: []string{"userspec", "groups"}}, positional: 1},
	"unshare":  {optSpec: optSpec{short: "S", long: []string{"setuid", "setgid", "wd", "root", "propagation", "map-user", "map-group"}}},
	"nsenter":  {optSpec: optSpec{short: "tSGwr", long: []string{"target", "setuid", "setgid", "wd", "root"}}},
	"systemd-run": {optSpec: optSpec{short: "pEHMu", long: []string{"property", "setenv", "host", "machine", "unit", "description", "slice", "uid", "gid", "nice",
		"working-directory", "on-active", "on-boot", "on-startup", "on-unit-active", "on-unit-inactive", "on-calendar", "timer-property", "path-property",
		"socket-property", "service-type", "expand-environment", "slice-inherit", "on-clock-change", "on-timezone-change"}}},
	"systemd-nspawn": {optSpec: optSpec{short: "DMuiSEpbjnZLx", long: []string{"directory", "machine", "user", "image", "setenv", "bind", "bind-ro", "network-interface",
		"network-veth-extra", "port", "capability", "drop-capability", "property", "register", "uuid", "slice", "chdir", "overlay", "overlay-ro", "tmpfs",
		"private-users", "notify-ready", "kill-signal", "link-journal", "resolv-conf", "timezone", "template", "network-bridge", "network-zone", "hostname"}}},
	"firejail": {},
	"proot":    {optSpec: optSpec{short: "rbwqkRS", long: []string{"rootfs", "bind", "cwd", "qemu", "kernel-release"}}},
	"chpst":    {optSpec: optSpec{short: "uUbe/nlLmdopfcr"}},
	"sshpass":  {optSpec: optSpec{short: "pfdP"}},
	"exec":     {optSpec: optSpec{short: "a"}},
	"command":  {},
	"builtin":  {},
	"xargs": {optSpec: optSpec{short: "adEILnPs", long: []string{"arg-file", "delimiter", "eof", "max-lines", "max-args", "max-procs", "max-chars",
		"process-slot-var"}}},
	"flock":      {optSpec: optSpec{short: "wE", long: []string{"timeout", "conflict-exit-code"}}, positional: 1},
	"runuser":    {optSpec: optSpec{short: "ugGs", long: []string{"user", "group", "supp-group", "shell"}}},
	"caffeinate": {optSpec: optSpec{short: "tw"}},
	// prlimit's resource options take their value attached (--nofile=1024, -n1024).
	"prlimit":          {optSpec: optSpec{short: "po", long: []string{"pid", "output"}}},
	"logsave":          {positional: 1},
	"systemd-inhibit":  {optSpec: optSpec{long: []string{"what", "who", "why", "mode"}}},
	"systemd-cat":      {optSpec: optSpec{short: "tp", long: []string{"identifier", "priority", "stderr-priority", "level-prefix", "namespace"}}},
	"dbus-run-session": {optSpec: optSpec{long: []string{"config-file", "dbus-daemon"}}},
	"dbus-launch":      {},
	"chronic":          {},
	"ifne":             {},
	"unbuffer":         {},
	"choom":            {optSpec: optSpec{short: "np", long: []string{"adjust", "pid"}}},
	"setpgid":          {},
	"fakeroot":         {optSpec: optSpec{short: "lisb", long: []string{"lib", "faked"}}},
	"faketime":         {optSpec: optSpec{short: "p", long: []string{"date-prog"}}, positional: 1},
	"eatmydata":        {},
	"torsocks":         {optSpec: optSpec{short: "upaP", long: []string{"user", "pass", "address", "port"}}},
	"torify":           {},
	"proxychains":      {optSpec: optSpec{short: "f"}},
	"proxychains4":     {optSpec: optSpec{short: "f"}},
	"xvfb-run":         {optSpec: optSpec{short: "efnpsw", long: []string{"error-file", "auth-file", "server-num", "xauth-protocol", "server-args", "wait"}}},
	"dumb-init":        {optSpec: optSpec{short: "r", long: []string{"rewrite"}}},
	"tini":             {optSpec: optSpec{short: "ep"}},
}

// specialWrappers have a case of their own in unwrap.
var specialWrappers = set("su", "script", "watch", "ssh", "rsh", "mosh", "busybox", "toybox", "bwrap", "capsh", "sg", "tmux", "screen", "parallel",
	"machinectl", "perf", "docker", "podman", "nerdctl", "kubectl", "oc", "find", "setarch", "linux32", "linux64", "uname26", "i386", "x86_64", "runcon")

// setarchNames are the architectures setarch takes before its options ("setarch x86_64 -R
// PROGRAM"); since util-linux 2.33 the architecture may be left out, and under one of its
// link names (linux64, x86_64, ...) there is none.
var setarchNames = set("uname26", "linux32", "linux64", "i386", "i486", "i586", "i686", "athlon", "x86_64", "ia64", "ppc", "ppc32", "ppc64", "ppc64le", "ppcle",
	"ppc32le", "s390", "s390x", "sparc", "sparc32", "sparc32bash", "sparc64", "mips", "mips32", "mips64", "alpha", "parisc", "parisc32", "parisc64", "armv7l",
	"armv8l", "aarch64", "arm64", "riscv32", "riscv64", "loongarch64")

// unwrap looks through a program that runs another one. It returns the inner command, or
// done when it analysed everything itself (a shell string: su -c, ssh, watch), or neither
// when name is not a wrapper (or wraps no command).
func (a *analyzer) unwrap(name string, ws []cword, in input, depth int, dyn *bool) (inner []cword, done bool) {
	args := ws[1:]
	switch name {
	case "env":
		opts, ops, _ := parseOpts(ws, 1, wrappers[name].optSpec)
		for _, o := range opts {
			if o.name == "S" || o.name == "split-string" {
				a.add("dynamic.env-split", o.word.at)
				return nil, true
			}
			if o.name == assignOpt && o.val != nil {
				n, v, _ := strings.Cut(o.val.val, "=")
				a.envAssign(n, v, o.val.at, true)
			}
		}
		if len(ops) == 0 {
			a.add("credential.env-dump", ws[0].at)
			return nil, true
		}
		return ops, false
	case "su":
		return nil, a.su(ws, in, depth)
	case "runuser":
		opts, _, _ := parseOpts(ws, 1, optSpec{short: "ugGsc", long: []string{"user", "group", "supp-group", "shell", "command"}, permute: true})
		if has(opts, "c", "command") || has(opts, "l", "login") && !has(opts, "u", "user") {
			return nil, a.su(ws, in, depth)
		}
	case "sudoedit":
		_, ops, _ := parseOpts(ws, 1, wrappers["sudo"].optSpec)
		for _, f := range ops {
			a.write(f)
		}
		return nil, true
	case "sudo":
		opts, ops, _ := parseOpts(ws, 1, wrappers[name].optSpec)
		if has(opts, "e", "edit") {
			for _, f := range ops {
				a.write(f)
			}
			return nil, true
		}
		if len(ops) == 0 {
			if has(opts, "s", "i", "shell", "login") {
				a.stdinScript(in, syntax.LangBash, depth+1, ws[0].at)
			}
			return nil, true
		}
		return ops, false
	case "flock":
		opts, ops, _ := parseOpts(ws, 1, optSpec{short: "wEc", long: []string{"timeout", "conflict-exit-code", "command"}})
		if c := value(opts, "c", "command"); c != nil {
			a.scriptWord(*c, syntax.LangBash, in, depth+1)
			return nil, true
		}
		if len(ops) == 0 {
			return nil, true
		}
		if len(ops) >= 2 && ops[1].lit && (ops[1].val == "-c" || ops[1].val == "--command") {
			if len(ops) > 2 {
				a.scriptWord(ops[2], syntax.LangBash, in, depth+1)
			}
			return nil, true
		}
		if len(ops) == 1 {
			return nil, true // flock FD
		}
		return ops[1:], false
	case "script":
		opts, _, _ := parseOpts(ws, 1, optSpec{short: "cEIOBTtm", long: []string{"command", "echo", "log-in", "log-out", "log-io", "log-timing", "logging-format", "output-limit"}, permute: true})
		if c := value(opts, "c", "command"); c != nil {
			a.scriptWord(*c, syntax.LangBash, in, depth+1)
		} else {
			a.stdinScript(in, syntax.LangBash, depth+1, ws[0].at)
		}
		return nil, true
	case "watch":
		opts, ops, _ := parseOpts(ws, 1, optSpec{short: "nq", long: []string{"interval", "equexit"}})
		if len(ops) == 0 {
			return nil, true
		}
		if has(opts, "x", "exec") {
			return ops, false
		}
		a.scriptWord(joinWords(ops), syntax.LangBash, input{}, depth+1)
		return nil, true
	case "ssh":
		a.ssh(ws, in, depth)
		return nil, true
	case "rsh":
		_, ops, _ := parseOpts(ws, 1, optSpec{short: "l", permute: false})
		if len(ops) > 0 {
			a.host(ops[0], true)
			if len(ops) > 1 {
				a.scriptWord(joinWords(ops[1:]), syntax.LangBash, in, depth+1)
			} else {
				a.stdinScript(in, syntax.LangBash, depth+1, ws[0].at)
			}
		}
		return nil, true
	case "mosh":
		_, ops, _ := parseOpts(ws, 1, optSpec{short: "p", long: []string{"ssh", "port", "predict", "family", "server", "client", "bind-server"}})
		if len(ops) > 0 {
			a.host(ops[0], true)
			rest := ops[1:]
			if len(rest) > 0 && rest[0].val == "--" {
				rest = rest[1:]
			}
			if len(rest) > 0 {
				return rest, false
			}
		}
		return nil, true
	case "docker", "podman", "nerdctl":
		return a.container(ws)
	case "kubectl", "oc":
		for i, w := range args {
			if w.lit && w.val == "--" && slices.ContainsFunc(args[:i], func(x cword) bool { return x.val == "exec" || x.val == "run" || x.val == "debug" }) && i+1 < len(args) {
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
		opts, ops, _ := parseOpts(ws, 1, optSpec{})
		if has(opts, "v", "V") || len(ops) == 0 {
			return nil, true
		}
		return ops, false
	case "xargs":
		*dyn = true
	case "setarch", "linux32", "linux64", "uname26", "i386", "x86_64":
		// [ARCH] [options] PROGRAM...: none of the options takes a value.
		_, ops, _ := parseOpts(ws, 1, optSpec{})
		if name == "setarch" && len(ops) > 0 && ops[0].lit && setarchNames[ops[0].val] {
			_, ops, _ = parseOpts(ops, 1, optSpec{})
		}
		if len(ops) == 0 {
			return nil, false
		}
		return ops, false
	case "runcon":
		// runcon CONTEXT COMMAND..., or runcon -u USER -r ROLE -t TYPE -l RANGE COMMAND...
		opts, ops, _ := parseOpts(ws, 1, optSpec{short: "urtl", long: []string{"user", "role", "type", "range"}})
		if !has(opts, "c", "u", "r", "t", "l", "compute", "user", "role", "type", "range") && len(ops) > 0 {
			ops = ops[1:]
		}
		if len(ops) == 0 {
			return nil, false
		}
		return ops, false
	case "bwrap":
		return bwrapCommand(ws), false
	case "capsh":
		// capsh [--options=...] -- ARGS: ARGS go to /bin/bash.
		for i, w := range args {
			if w.lit && w.val == "--" {
				a.shell("bash", append([]cword{ws[0]}, args[i+1:]...), in, depth, false)
				return nil, true
			}
		}
		return nil, true
	case "sg":
		// sg GROUP [-c] COMMAND: the command is a shell string.
		_, ops, _ := parseOpts(ws, 1, optSpec{})
		if len(ops) >= 2 {
			rest := ops[1:]
			if rest[0].lit && rest[0].val == "-c" {
				rest = rest[1:]
			}
			if len(rest) > 0 {
				a.scriptWord(joinWords(rest), syntax.LangBash, in, depth+1)
			}
		}
		return nil, true
	case "tmux":
		a.tmux(ws, depth)
		return nil, true
	case "screen":
		opts, ops, _ := parseOpts(ws, 1, optSpec{short: "SceEhptsTlXL", long: []string{"logfile"}})
		if x := value(opts, "X"); x != nil {
			a.add("dynamic.script", x.at) // a command for a running session
			return nil, true
		}
		if len(ops) == 0 {
			return nil, true
		}
		return ops, false
	case "parallel":
		_, ops, _ := parseOpts(ws, 1, optSpec{short: "jSadEIlLnNPsX", long: []string{"jobs", "sshlogin", "arg-file", "delimiter", "max-args", "max-lines", "max-procs",
			"basefile", "workdir", "joblog", "results", "tmpdir", "colsep", "timeout", "env", "tag-string", "load", "memfree", "retries", "transfer-file", "return"}})
		end := slices.IndexFunc(ops, func(w cword) bool { return w.lit && strings.HasPrefix(w.val, ":::") })
		if end < 0 {
			end = len(ops)
		}
		switch {
		case end == 0:
			a.add("dynamic.script", ws[0].at) // no template: the arguments are the commands
		case end == 1:
			a.scriptWord(ops[0], syntax.LangBash, input{}, depth+1)
		default:
			a.simpleDyn(ops[:end], depth)
		}
		return nil, true
	case "machinectl":
		_, ops, _ := parseOpts(ws, 1, optSpec{short: "EpHMs", long: []string{"setenv", "property", "host", "machine", "uid", "signal", "kill-whom", "output", "lines"}, permute: false})
		if len(ops) >= 1 && (ops[0].val == "shell" || ops[0].val == "login") {
			_, rest, _ := parseOpts(ops, 1, optSpec{short: "E", long: []string{"setenv", "uid"}})
			if len(rest) >= 2 {
				return rest[1:], false
			}
		}
		return nil, true
	case "perf":
		if len(args) > 0 && (args[0].val == "record" || args[0].val == "stat" || args[0].val == "trace" || args[0].val == "top" || args[0].val == "sched" || args[0].val == "mem") {
			_, ops, _ := parseOpts(ws, 2, optSpec{short: "eoaCpPtGFcdjrLmTIDsu", long: []string{"event", "output", "pid", "tid", "cpu", "cgroup", "freq", "count",
				"call-graph", "mmap-pages", "repeat", "delay", "filter", "duration"}})
			if len(ops) > 0 {
				return ops, false
			}
		}
		return nil, true
	}
	spec, ok := wrappers[name]
	if !ok {
		return nil, false
	}
	_, ops, _ := parseOpts(ws, 1, spec.optSpec)
	if len(ops) <= spec.positional {
		return nil, false
	}
	return ops[spec.positional:], false
}

// bwrap's options take zero, one, two or three values.
var bwrapArgs = map[string]int{"bind": 2, "ro-bind": 2, "dev-bind": 2, "bind-try": 2, "ro-bind-try": 2, "dev-bind-try": 2, "symlink": 2, "setenv": 2,
	"file": 2, "bind-data": 2, "ro-bind-data": 2, "chmod": 2, "overlay": 3, "chdir": 1, "uid": 1, "gid": 1, "hostname": 1, "proc": 1, "dev": 1, "tmpfs": 1,
	"dir": 1, "remount-ro": 1, "exec-label": 1, "file-label": 1, "seccomp": 1, "add-seccomp-fd": 1, "info-fd": 1, "json-status-fd": 1, "block-fd": 1,
	"userns-block-fd": 1, "sync-fd": 1, "userns": 1, "userns2": 1, "pidns": 1, "cap-add": 1, "cap-drop": 1, "perms": 1, "size": 1, "overlay-src": 1,
	"tmp-overlay": 1, "ro-overlay": 1, "args": 1, "unsetenv": 1, "lock-file": 1, "argv0": 1, "mqueue": 1, "level-prefix": 0}

func bwrapCommand(ws []cword) []cword {
	i := 1
	for i < len(ws) && ws[i].lit && strings.HasPrefix(ws[i].val, "--") {
		if ws[i].val == "--" {
			i++
			break
		}
		i += 1 + bwrapArgs[strings.TrimPrefix(ws[i].val, "--")]
	}
	if i >= len(ws) {
		return nil
	}
	return ws[i:]
}

// tmux: new-session, new-window, split-window, respawn-*, run-shell, display-popup take a
// shell command (the remaining words, joined).
func (a *analyzer) tmux(ws []cword, depth int) {
	_, ops, _ := parseOpts(ws, 1, optSpec{short: "cCfLST"})
	if len(ops) == 0 || !ops[0].lit {
		return
	}
	switch ops[0].val {
	case "new", "new-session", "new-window", "neww", "split-window", "splitw", "respawn-pane", "respawnp", "respawn-window", "respawnw",
		"run-shell", "run", "display-popup", "popup", "pipe-pane", "pipep", "if-shell", "if":
		_, rest, _ := parseOpts(ops, 1, optSpec{short: "cefFlnstxy"})
		if len(rest) > 0 {
			a.scriptWord(joinWords(rest), syntax.LangBash, input{}, depth+1)
		}
	case "send-keys", "send":
		a.add("dynamic.script", ops[0].at) // keystrokes into a running shell
	}
}

// su -c CMD: the command is a shell string. Without -c, a login shell reads stdin.
func (a *analyzer) su(ws []cword, in input, depth int) bool {
	opts, _, _ := parseOpts(ws, 1, optSpec{short: "cgGsw", long: []string{"command", "group", "supp-group", "shell", "whitelist-environment", "session-command"}, permute: true})
	if c := value(opts, "c", "command", "session-command"); c != nil {
		a.scriptWord(*c, syntax.LangBash, in, depth+1)
		return true
	}
	a.stdinScript(in, syntax.LangBash, depth+1, ws[0].at)
	return true
}

// sshSpec is OpenSSH's getopt string: the letters that take a value.
var sshSpec = optSpec{short: "bceilmopBDEFIJLOPQRSWw"}

// ssh [options] HOST [options] [COMMAND...]: OpenSSH parses options again after the host
// (unless "--" came before it). The remote login shell runs COMMAND joined by spaces, or
// reads its stdin when there is none.
func (a *analyzer) ssh(ws []cword, in input, depth int) {
	opts, ops, _ := parseOpts(ws, 1, sshSpec)
	terminated := false
	for i := 1; i < len(ws) && len(ops) > 0; i++ {
		if ws[i].lit && ws[i].val == "--" {
			terminated = true
			break
		}
		if ws[i].at == ops[0].at {
			break
		}
	}
	if len(ops) == 0 {
		a.sshOptions(opts, depth)
		return
	}
	a.host(ops[0], true)
	rest := ops[1:]
	if !terminated {
		more, r, _ := parseOpts(rest, 0, sshSpec)
		opts, rest = append(opts, more...), r
	}
	a.sshOptions(opts, depth)
	if has(opts, "R", "D", "L", "w") {
		a.add("network.listen", ops[0].at)
	}
	if has(opts, "N", "G", "s") && len(rest) == 0 {
		return
	}
	if len(rest) > 0 {
		a.scriptWord(joinWords(rest), syntax.LangBash, in, depth+1)
		return
	}
	a.stdinScript(in, syntax.LangBash, depth+1, ws[0].at)
}

// sshOptions: -o settings that run commands (ProxyCommand, LocalCommand, ...) are read as
// local shell scripts; an identity file is checked as a credential path.
func (a *analyzer) sshOptions(opts []opt, depth int) {
	for _, o := range opts {
		if o.val == nil {
			continue
		}
		switch o.name {
		case "o":
			v := o.val.val
			k := strings.ToLower(strings.TrimSpace(v))
			for _, s := range []string{"proxycommand", "localcommand", "knownhostscommand", "remotecommand"} {
				if strings.HasPrefix(k, s) {
					rest := strings.TrimLeft(v[len(s):], " =\t")
					off := len(v) - len(rest)
					if rest != "" && !strings.EqualFold(rest, "none") {
						a.scriptWord(subWord(*o.val, off), syntax.LangBash, input{}, depth+1)
					}
				}
			}
		case "J":
			a.host(*o.val, true)
		}
	}
}

var containerValueOpts = []string{"e", "env", "env-file", "v", "volume", "p", "publish", "name", "w", "workdir", "u", "user", "entrypoint", "network", "net",
	"l", "label", "mount", "h", "hostname", "add-host", "cap-add", "cap-drop", "device", "pid", "ipc", "uts", "userns", "restart", "m", "memory", "cpus",
	"platform", "pull", "log-driver", "log-opt", "tmpfs", "security-opt", "ulimit", "gpus", "runtime", "stop-signal", "a", "attach", "cidfile", "dns",
	"detach-keys", "H", "host", "context", "config", "log-level", "c", "group-add", "expose", "label-file", "link", "volumes-from", "ip", "mac-address",
	"health-cmd", "shm-size", "cgroupns", "cgroup-parent", "index", "pod", "f", "file", "project-name", "project-directory", "profile"}

// container: docker/podman exec|run ... then the command inside, after checking for flags
// that hand the container the host (privileged, host namespaces, the host's root mounted).
func (a *analyzer) container(ws []cword) ([]cword, bool) {
	i := 1
	skip := func() {
		for i < len(ws) && ws[i].lit && strings.HasPrefix(ws[i].val, "-") && ws[i].val != "-" {
			v := ws[i].val
			if v == "--" {
				i++
				return
			}
			a.containerFlag(ws, i)
			i++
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

var dangerousCaps = set("all", "sys_admin", "sys_module", "sys_ptrace", "sys_rawio", "dac_read_search", "dac_override", "net_admin", "bpf", "sys_boot", "mknod")

func (a *analyzer) containerFlag(ws []cword, i int) {
	v := ws[i].val
	val := ""
	if i+1 < len(ws) {
		val = ws[i+1].val
	}
	k, x, eq := strings.Cut(strings.TrimLeft(v, "-"), "=")
	if eq {
		val = x
	} else if !strings.HasPrefix(v, "--") && len(v) > 2 {
		k, val = v[1:2], v[2:] // -v/:/host
	}
	switch {
	case k == "privileged":
		a.add("privilege.container", ws[i].at)
	case (k == "pid" || k == "userns" || k == "uts" || k == "ipc" || k == "cgroupns") && val == "host":
		a.add("privilege.container", ws[i].at)
	case k == "cap-add" && dangerousCaps[strings.TrimPrefix(strings.ToLower(val), "cap_")]:
		a.add("privilege.container", ws[i].at)
	case k == "security-opt" && strings.Contains(val, "unconfined"), k == "device":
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
		c := clean(src)
		if broadPath(c) || systemPath(c) && c != "/srv" && c != "/opt" || c == "/var/run/docker.sock" || c == "/run/docker.sock" || credentialPath(c) != "" {
			a.add("privilege.container", ws[i].at)
		}
	}
}

// find: -delete at a broad or system path, writes of -fprint*, and the commands of -exec/-ok
// (with the found paths appended when it runs).
func (a *analyzer) find(ws []cword, depth int) {
	var starts []cword
	i := 1
	for i < len(ws) && ws[i].lit && (ws[i].val == "-H" || ws[i].val == "-L" || ws[i].val == "-P" || strings.HasPrefix(ws[i].val, "-O")) {
		i++
	}
	if i < len(ws) && ws[i].val == "-D" {
		i += 2
	}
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
				if !s.lit || s.glob || pathIs(s, broadPath) || pathIs(s, rootDir) {
					high = true
				}
			}
			if high {
				a.add("destructive.find-delete", ws[i].at)
			} else {
				a.add("destructive.find-delete-local", ws[i].at)
			}
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			if i+1 < len(ws) {
				a.write(ws[i+1])
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			j := i + 1
			for j < len(ws) && !(ws[j].lit && (ws[j].val == ";" || ws[j].val == "+")) {
				j++
			}
			if j > i+1 {
				cmd := ws[i+1 : j]
				if removers[progName(cmd[0].val)] && slices.ContainsFunc(starts, func(s cword) bool { return !s.lit || s.glob || pathIs(s, broadPath) || pathIs(s, rootDir) }) {
					a.add("destructive.find-delete", cmd[0].at)
				}
				a.simpleDyn(cmd, depth)
			}
			i = j
		}
	}
}

// simpleDyn analyses a command whose arguments are completed when it runs (find -exec).
func (a *analyzer) simpleDyn(ws []cword, depth int) {
	dyn := true
	for guard := 0; len(ws) > 0; guard++ {
		if guard == MaxWrappers {
			a.add("limits.wrappers", ws[0].at)
			return
		}
		if !ws[0].lit {
			a.add("dynamic.command-name", ws[0].at)
			return
		}
		if !a.nameOK(ws[0]) {
			return
		}
		name := stem(progName(ws[0].val))
		inner, done := a.unwrap(name, ws, input{}, depth, &dyn)
		if done {
			return
		}
		if inner == nil {
			a.program(name, ws, input{}, depth, true)
			return
		}
		ws = inner
	}
}

// homeOrSystem: a directory where unpacking an archive can replace files that matter.
func homeOrSystem(d string) bool {
	c := clean(d)
	if c == "" {
		return false
	}
	return broadPath(c) || systemPath(c) || rootDir(c) || writeCode(strings.TrimSuffix(c, "/")+"/x") != "" && writeCode(strings.TrimSuffix(c, "/")+"/x") != "destructive.etc-write" ||
		strings.HasPrefix(c, "/etc") || strings.HasSuffix(c, "/.ssh") || path.Base(c) == ".ssh"
}

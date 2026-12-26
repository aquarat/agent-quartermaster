package cmdcheck

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

// program applies the rules of one program (after wrappers were looked through) to its words.
// dyn: more arguments are appended when it runs (xargs, find -exec).
func (a *analyzer) program(name string, ws []cword, in input, depth int, dyn bool) {
	args := ws[1:]
	if depth == 0 && execspec.UnknownProgram(ws[0].val) {
		a.trailing(ws, in, dyn)
	}
	a.argChecks(name, args)
	a.commandValues(name, args, depth)
	if strings.HasPrefix(path.Clean(ws[0].val), "/etc/init.d/") && len(args) > 0 {
		a.service(name, args[0])
	}
	if sh := shellName(name); sh != "" {
		a.shell(sh, ws, in, depth, dyn)
		return
	}
	if a.interpreter(name, ws, in, depth) {
		return
	}
	switch name {
	case "eval":
		a.add("dynamic.eval", ws[0].at)
		for _, w := range args {
			if !w.lit {
				if p := wordProducer(w.src); p == prodDownload {
					a.add("network.pipe-to-shell", w.at)
				} else if p == prodDecode {
					a.add("obfuscation.decode-exec", w.at)
				}
			}
		}
	case "source", ".":
		ops := args
		if len(ops) > 0 && ops[0].lit && ops[0].val == "--" {
			ops = ops[1:]
		}
		if len(ops) > 0 {
			f := ops[0]
			switch {
			case !f.lit:
				a.dynScript(f, "dynamic.source-computed")
			case stdinPath(f.val):
				a.stdinScript(in, syntax.LangBash, depth+1, f.at)
			case strings.HasPrefix(path.Clean(f.val), "/dev/fd/") || strings.HasPrefix(path.Clean(f.val), "/proc/"):
				a.add("dynamic.source-computed", f.at)
			case a.written[cleanWritten(f.val)]:
				a.add("dynamic.write-exec", f.at)
			default:
				a.add("dynamic.source", f.at)
			}
		}
	case "alias":
		for _, w := range args {
			if n, _, ok := strings.Cut(w.val, "="); ok {
				a.funcs[n] = true
				a.add("dynamic.function", w.at)
			}
		}
	case "trap":
		ops := args
		for len(ops) > 0 && ops[0].lit && strings.HasPrefix(ops[0].val, "-") && ops[0].val != "-" {
			if ops[0].val == "--" {
				ops = ops[1:]
				break
			}
			if ops[0].val == "-p" || ops[0].val == "-l" || ops[0].val == "-P" {
				return
			}
			ops = ops[1:]
		}
		if len(ops) > 1 && !(ops[0].lit && (ops[0].val == "" || ops[0].val == "-")) {
			a.add("dynamic.trap", ops[0].at)
			a.scriptWord(ops[0], syntax.LangBash, input{}, depth+1)
		}
	case "read":
		if _, ops, _ := parseOpts(ws, 1, optSpec{short: "adeinNptu", permute: true}); len(ops) > 0 {
			for _, n := range ops {
				a.envAssign(n.val, "", n.at, false)
			}
		}
	case "printf":
		if opts, _, _ := parseOpts(ws, 1, optSpec{short: "v"}); value(opts, "v") != nil {
			v := value(opts, "v")
			a.envAssign(v.val, "", v.at, false)
		}
	case "gpg", "gpg2":
		if hasFlag(args, "", "export-secret-keys", "export-secret-subkeys", "export-ssh-key") {
			a.add("credential.file", ws[0].at)
		}
	case "loginctl":
		if len(args) > 0 && args[0].val == "enable-linger" {
			a.add("persistence.systemd", args[0].at)
		}
	case "make", "gmake", "bmake":
		if f := value(func() []opt {
			o, _, _ := parseOpts(ws, 1, optSpec{short: "fCIjlo", long: []string{"file", "makefile", "directory"}, permute: true})
			return o
		}(), "f", "file", "makefile"); f != nil {
			a.scriptFile(*f, input{}, 0, 0, false)
		}
	case "zip":
		if v := value(func() []opt {
			o, _, _ := parseOpts(ws, 1, optSpec{long: []string{"unzip-command"}, short: "bnPtxiOZ", permute: true})
			return o
		}(), "unzip-command"); v != nil {
			a.scriptWord(*v, syntax.LangBash, input{}, depth+1)
		}
		for i, w := range args {
			if w.val == "-TT" && i+1 < len(args) {
				a.scriptWord(args[i+1], syntax.LangBash, input{}, depth+1)
			}
		}
	case "man":
		if p := value(func() []opt { o, _, _ := parseOpts(ws, 1, optSpec{short: "PCMLmSesp", permute: true}); return o }(), "P"); p != nil {
			a.scriptWord(*p, syntax.LangBash, input{}, depth+1)
		}
	case "vi", "vim", "nvim", "view", "ex", "gvim", "sqlite3", "psql", "mysql", "mariadb", "gdb", "lldb", "dc", "ed", "redis-cli":
		// Tools that run shell commands from their own command language.
		for _, w := range args {
			l := strings.ToLower(w.val)
			if w.lit && (strings.Contains(l, "!") || strings.Contains(l, ".shell") || strings.Contains(l, ".system") || strings.Contains(l, "shell ") ||
				strings.Contains(l, "system(") || strings.Contains(l, ":sh") || strings.HasPrefix(l, "+") && len(l) > 1 || strings.Contains(l, "\\!")) {
				a.add("script.interpreter-code", w.at)
			}
		}
	case "mapfile", "readarray":
		if opts, _, _ := parseOpts(ws, 1, optSpec{short: "dnOsuCc", permute: true}); has(opts, "C") {
			a.add("dynamic.expand-eval", ws[0].at)
		}
	case "hash":
		if opts, _, _ := parseOpts(ws, 1, optSpec{short: "p", permute: true}); has(opts, "p") {
			a.add("dynamic.path-change", ws[0].at)
		}
	case "enable":
		if opts, _, _ := parseOpts(ws, 1, optSpec{short: "f", permute: true}); has(opts, "f") {
			a.add("dynamic.load-code", ws[0].at)
		}
	case "set":
		if len(args) == 0 {
			a.add("credential.env-dump", ws[0].at)
		}
	case "printenv":
		if !slices.ContainsFunc(args, func(w cword) bool { return !strings.HasPrefix(w.val, "-") }) {
			a.add("credential.env-dump", ws[0].at)
		}
	case "export", "declare", "typeset":
		if !slices.ContainsFunc(args, func(w cword) bool { return !strings.HasPrefix(w.val, "-") }) && (name == "export" || len(args) == 0 || hasFlag(args, "px")) {
			a.add("credential.env-dump", ws[0].at)
		}
	case "ps":
		if slices.ContainsFunc(args, func(w cword) bool { return strings.Contains(w.val, "environ") }) {
			a.add("credential.process-env", ws[0].at)
		}
		for _, w := range args {
			if w.lit && !strings.HasPrefix(w.val, "-") && strings.Contains(w.val, "e") && strings.Trim(w.val, "auxwefjlrTSHhcmnvZ") == "" {
				a.add("credential.process-env", w.at)
			}
		}
	case "rm", "unlink":
		a.rm(ws, dyn)
	case "mkswap", "mke2fs", "mkdosfs", "mkntfs", "mkexfatfs", "mkfatfs":
		a.add("destructive.mkfs", ws[0].at)
	case "wipefs":
		if !hasFlag(args, "n", "no-act") && len(args) > 0 {
			a.add("destructive.wipe", ws[0].at)
		}
	case "shred", "blkdiscard":
		a.add("destructive.wipe", ws[0].at)
	case "fdisk", "sfdisk", "gdisk", "sgdisk", "cfdisk", "parted", "cgdisk":
		if !hasFlag(args, "lpd", "list", "dump", "print", "version", "help") && !slices.ContainsFunc(args, func(w cword) bool { return w.val == "print" }) {
			a.add("destructive.partition", ws[0].at)
		}
	case "dd":
		for _, w := range args {
			if strings.HasPrefix(w.val, "of=") && w.lit {
				a.write(subWord(w, 3))
			}
		}
	case "truncate":
		_, ops, _ := parseOpts(ws, 1, optSpec{short: "rs", long: []string{"size", "reference"}, permute: true})
		for _, w := range ops {
			a.write(w)
		}
	case "tee":
		_, ops, _ := parseOpts(ws, 1, optSpec{long: []string{"output-error"}, permute: true})
		for _, w := range ops {
			a.write(w)
		}
	case "split":
		// --filter=COMMAND: the shell runs COMMAND for every piece. split has no other long
		// option that starts with f, so getopt takes any abbreviation of it.
		for i, w := range args {
			if !w.lit || !strings.HasPrefix(w.val, "--f") {
				continue
			}
			if n, _, eq := strings.Cut(w.val[2:], "="); !strings.HasPrefix("filter", n) {
				continue
			} else if eq {
				a.scriptWord(subWord(w, 3+len(n)), syntax.LangBash, input{}, depth+1)
			} else if i+1 < len(args) {
				a.scriptWord(args[i+1], syntax.LangBash, input{}, depth+1)
			}
		}
	case "cp", "install", "ln", "mv":
		a.copyLike(name, ws)
	case "rsync":
		a.rsync(ws, depth)
	case "tar", "bsdtar", "gtar":
		a.tar(ws, depth)
	case "unzip", "7z", "7za", "bsdunzip":
		a.unzip(name, ws)
	case "sed":
		a.sed(ws)
	case "chmod", "chown", "chgrp", "setfacl", "chattr", "chcon":
		a.chmod(name, ws)
	case "git":
		a.git(args)
	case "crontab":
		opts, ops, _ := parseOpts(ws, 1, optSpec{short: "u", long: []string{"user"}, permute: true})
		if len(ops) > 0 || !has(opts, "l", "list") {
			a.add("persistence.crontab", ws[0].at)
		}
	case "at", "batch":
		if !hasFlag(args, "lqdrc", "list") {
			a.add("persistence.at", ws[0].at)
		}
	case "systemctl":
		a.systemctl(ws)
		if slices.ContainsFunc(args, func(w cword) bool {
			return w.val == "show-environment" || strings.EqualFold(w.val, "Environment") || w.val == "-pEnvironment"
		}) {
			a.add("credential.env-dump", ws[0].at)
		}
	case "service":
		_, ops, _ := parseOpts(ws, 1, optSpec{})
		if len(ops) >= 2 {
			a.service(ops[0].val, ops[1])
		}
	case "reboot", "poweroff", "halt", "shutdown", "kexec", "telinit":
		if !(name == "shutdown" && hasFlag(args, "c", "cancel")) {
			a.add("service.reboot", ws[0].at)
		}
	case "init":
		if len(args) == 1 && strings.Contains("0156sS", args[0].val) {
			a.add("service.reboot", ws[0].at)
		}
	case "iptables", "ip6tables", "iptables-legacy", "ip6tables-legacy", "iptables-nft", "ip6tables-nft", "ebtables", "arptables":
		a.iptables(ws)
	case "iptables-restore", "ip6tables-restore", "iptables-legacy-restore", "iptables-nft-restore":
		a.add("service.firewall", ws[0].at)
	case "nft":
		a.nft(ws)
	case "ufw":
		a.ufw(ws)
	case "ip":
		a.ipCmd(ws)
	case "ifdown":
		a.add("service.network-down", ws[0].at)
	case "ifconfig":
		if slices.ContainsFunc(args, func(w cword) bool { return w.val == "down" }) {
			a.add("service.network-down", ws[0].at)
		}
	case "tailscale":
		if slices.ContainsFunc(args, func(w cword) bool { return w.val == "down" || w.val == "logout" }) {
			a.add("service.network-down", ws[0].at)
		}
	case "wg-quick":
		if len(args) > 0 && args[0].val == "down" {
			a.add("service.network-down", ws[0].at)
		}
	case "nmcli":
		j := " " + strings.Join(vals(args), " ") + " "
		for _, x := range []string{" networking off ", " radio all off ", " connection down ", " con down ", " c down ", " device disconnect ", " dev disconnect ", " d disconnect "} {
			if strings.Contains(j, x) {
				a.add("service.network-down", ws[0].at)
				break
			}
		}
	case "kill":
		a.kill(args)
	case "killall", "pkill", "killall5":
		a.pkill(name, ws)
	case "useradd", "adduser", "usermod", "userdel", "deluser", "groupadd", "addgroup", "groupmod", "groupdel", "delgroup", "gpasswd", "passwd", "chpasswd", "chsh", "chfn", "vipw", "vigr", "newusers", "chage":
		if !(name == "chage" && hasFlag(args, "l", "list")) && !(name == "passwd" && hasFlag(args, "S", "status")) {
			a.add("privilege.accounts", ws[0].at)
		}
	case "ssh-copy-id":
		a.add("persistence.ssh-keys", ws[0].at)
		if _, ops, _ := parseOpts(ws, 1, optSpec{short: "iopFt", permute: true}); len(ops) > 0 {
			a.host(ops[len(ops)-1], true)
		}
	case "curl":
		a.curl(ws)
	case "wget":
		a.wget(ws)
	case "http", "https", "xh", "httpie", "aria2c", "fetch", "lwp-request":
		for _, w := range args {
			if w.lit && !strings.HasPrefix(w.val, "-") {
				a.host(w, false)
			}
		}
	case "nc", "ncat", "netcat":
		a.netcat(ws)
	case "socat":
		code := "network.raw"
		for _, w := range args {
			u := strings.ToUpper(w.val)
			if strings.Contains(u, "EXEC:") || strings.Contains(u, "SYSTEM:") {
				code = "network.reverse-shell"
				break
			}
			if strings.Contains(u, "LISTEN:") {
				code = "network.listen"
			}
		}
		a.add(code, ws[0].at)
	case "telnet":
		a.add("network.raw", ws[0].at)
		if _, ops, _ := parseOpts(ws, 1, optSpec{short: "lbneX"}); len(ops) > 0 {
			a.host(ops[0], false)
		}
	case "scp", "sftp":
		_, ops, _ := parseOpts(ws, 1, optSpec{short: "cFiJloPSXBD", permute: true})
		for _, w := range ops {
			if name == "sftp" || remoteSpec(w.val) || !w.lit {
				a.host(w, true)
			}
		}
	}
	if strings.HasPrefix(name, "mkfs") {
		a.add("destructive.mkfs", ws[0].at)
	}
}

// trailing: the argv's first word is a program the lists do not know (execspec.UnknownProgram),
// so it may be a wrapper they do not name, and the classifier counts every later word as a
// command position (docs/EXEC.md §5). The first later word that names a listed program (a
// shell, an interpreter, a privilege tool, a wrapper, ...) is read as the start of the command
// the first word runs: a script given to a shell there is parsed, and refused when it cannot
// be read. A listed name that ends the argv has nothing to read unless stdin or the arguments
// that are appended when it runs can be its script.
func (a *analyzer) trailing(ws []cword, in input, dyn bool) {
	for i := 1; i < len(ws); i++ {
		if !ws[i].lit || !execspec.ListedProgram(ws[i].val) {
			continue
		}
		// Each such reading may find another one behind it: no more of them than wrappers.
		if a.trails++; a.trails > MaxWrappers {
			a.add("limits.wrappers", ws[i].at)
			return
		}
		switch {
		case dyn:
			a.simpleDyn(ws[i:], 0)
		case i+1 < len(ws) || in.kind == inTop:
			a.simple(ws[i:], in, 0)
		}
		return
	}
}

func vals(ws []cword) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.val
	}
	return out
}

// hasFlag reports whether the options (words up to "--") carry one of the given short
// letters (in a cluster) or long names.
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
		if letters != "" && len(v) > 1 && v[0] == '-' && strings.ContainsAny(v[1:], letters) {
			return true
		}
	}
	return false
}

// commandValues: an option or setting whose value is a command line (classify.json
// command_options and command_settings: --to-command=, --rsh, core.pager=, ProxyCommand=,
// alias.x=) has that value read as a shell script.
func (a *analyzer) commandValues(name string, args []cword, depth int) {
	if name == "find" || name == "xargs" {
		return
	}
	for i, w := range args {
		if !w.lit {
			continue
		}
		switch {
		case execspec.CommandSetting(w.val):
			if j := strings.IndexByte(w.val, '='); j >= 0 && j+1 < len(w.val) {
				a.scriptWord(subWord(w, j+1), syntax.LangBash, input{}, depth+1)
			}
		case strings.HasPrefix(w.val, "-") && execspec.CommandOption(w.val):
			var v *cword
			if j := strings.IndexByte(w.val, '='); j >= 0 {
				s := subWord(w, j+1)
				v = &s
			} else if i+1 < len(args) {
				v = &args[i+1]
			}
			if v != nil && v.val != "" {
				s := *v
				if rest, ok := strings.CutPrefix(s.val, "exec="); ok && s.lit { // tar --checkpoint-action=exec=CMD
					s = subWord(s, len(s.val)-len(rest))
				}
				a.scriptWord(s, syntax.LangBash, input{}, depth+1)
			}
		}
	}
}

// argChecks run on every argument of every program: credential paths, /dev/tcp, blobs,
// array-subscript injection.
func (a *analyzer) argChecks(name string, args []cword) {
	meta := metaOnly[name]
	for _, w := range args {
		if !w.lit {
			if code := patternCode(w, globCredential); code != "" && code != "credential.ssh-dir" && !removers[name] && !meta {
				a.add(code, w.at)
			}
			continue
		}
		for _, c := range pathCandidates(w) {
			if strings.Contains(c.val, "/dev/tcp/") || strings.Contains(c.val, "/dev/udp/") {
				a.add("network.dev-tcp", c.at)
				continue
			}
			code := pathCode(c, credentialPath)
			if c.glob && code == "" {
				code = globCode(c, credentialSamples, credentialPath)
			}
			if code == "" || removers[name] {
				continue
			}
			switch {
			case meta && code == "credential.ssh-dir":
			case meta:
				a.add("credential.listing", c.at)
			case code == "credential.ssh-dir":
				if readers[name] {
					a.add("credential.ssh-key", c.at)
				}
			default:
				a.add(code, c.at)
			}
		}
		if encodedBlob(w.val) {
			a.add("obfuscation.encoded-blob", w.at)
		}
	}
}

// pathCandidates: the word itself, the value of --opt=VALUE or key=VALUE, and the path of a
// file:// URL, when it has no spaces (a script is analysed as a script, not as a path).
func pathCandidates(w cword) []cword {
	if strings.ContainsAny(w.val, " \t\n") {
		return nil
	}
	out := []cword{w}
	if i := strings.IndexByte(w.val, '='); i >= 0 {
		out = append(out, subWord(w, i+1))
	}
	if strings.HasPrefix(strings.ToLower(w.val), "file://") {
		out = append(out, subWord(w, len("file://")))
	}
	return out
}

// metaOnly programs look at names, owners or modes, not at contents.
var metaOnly = set("ls", "stat", "du", "test", "[", "file", "dirname", "basename", "realpath", "readlink", "namei", "getfacl", "lsattr", "chmod",
	"chown", "chgrp", "mkdir", "touch", "restorecon", "chcon", "setfacl", "chattr", "find", "tree", "exa", "eza", "lsd", "wc", "md5sum", "sha256sum", "sha1sum", "b2sum", "cksum")

// removers delete; that is judged by the destructive rules, not as reading.
var removers = set("rm", "unlink", "shred", "rmdir")

// readers copy or print what is in a directory tree.
var readers = set("tar", "bsdtar", "zip", "cp", "rsync", "scp", "cat", "base64", "xxd", "od", "hexdump", "cpio", "pax", "7z", "gzip", "grep", "rg", "find")

func (a *analyzer) rm(ws []cword, dyn bool) {
	opts, targets, _ := parseOpts(ws, 1, optSpec{permute: true})
	recursive := has(opts, "r", "R", "recursive")
	if has(opts, "no-preserve-root") {
		a.add("destructive.rm-broad", ws[0].at)
	}
	if dyn && recursive {
		a.add("destructive.dynamic-path", ws[0].at)
	}
	for _, t := range targets {
		code := ""
		if t.lit {
			code = pathCode(t, writeCode)
			if code == "" && t.glob {
				code = globCode(t, writeSamples, writeCode)
			}
		}
		dir := t // the directory a trailing wildcard is in
		dir.val = strings.TrimRight(t.val, "*")
		switch {
		case !t.lit:
			if recursive {
				a.add("destructive.dynamic-path", t.at)
			}
		case recursive && (pathIs(t, broadPath) || t.glob):
			a.add("destructive.rm-broad", t.at)
		case recursive && pathIs(t, systemPath):
			a.add("destructive.rm-system", t.at)
		case code != "" && code != "destructive.etc-write":
			a.add(code, t.at)
		case recursive:
			a.add("destructive.rm-recursive", t.at)
		case t.glob && pathIs(dir, broadPath):
			a.add("destructive.rm-wildcard", t.at)
		case pathIs(t, systemFile):
			a.add("destructive.system-file", t.at)
		}
	}
}

// copyLike: cp/install/ln/mv write their destination (the last operand, or -t DIR); a
// directory destination receives each source under its own name. mv also removes its sources.
func (a *analyzer) copyLike(name string, ws []cword) {
	spec := optSpec{short: "tSmogT", long: []string{"target-directory", "suffix", "mode", "owner", "group", "backup", "reflink", "sparse", "preserve", "context"}, permute: true}
	if name == "ln" || name == "mv" || name == "cp" {
		spec.short = "tS"
	}
	opts, ops, _ := parseOpts(ws, 1, spec)
	dirs := []*cword{value(opts, "t", "target-directory")}
	if name == "install" && has(opts, "d", "directory") {
		for _, d := range ops {
			a.write(d)
		}
		return
	}
	if dirs[0] == nil {
		if len(ops) < 2 && name != "ln" || len(ops) == 0 {
			return
		}
		dest := ops[len(ops)-1]
		ops = ops[:len(ops)-1]
		a.write(dest)
		dirs[0] = &dest
		if name == "ln" && len(ops) == 0 {
			return
		}
	} else {
		d := *dirs[0]
		d.val = strings.TrimSuffix(d.val, "/") + "/"
		a.write(d)
	}
	// A directory destination: each source arrives under its base name (a trailing slash
	// says it is one; without one it may be, so both are checked).
	d := dirs[0]
	if d.lit && !d.glob {
		for _, s := range ops {
			if s.lit && s.val != "" {
				joined := *d
				joined.val = path.Join(d.val, path.Base(s.val))
				if code := pathCode(joined, writeCode); code != "" && code != pathCode(*d, writeCode) {
					a.add(code, d.at)
				}
				a.remember(joined.val)
			}
		}
	}
	if name == "mv" {
		for _, s := range ops {
			if s.lit && (pathIs(s, systemPath) || pathIs(s, systemFile)) {
				a.add("destructive.system-file", s.at)
			}
		}
	}
}

func (a *analyzer) rsync(ws []cword, depth int) {
	opts, ops, _ := parseOpts(ws, 1, optSpec{short: "eBfMT", long: []string{"rsh", "rsync-path", "filter", "exclude", "include", "exclude-from", "include-from",
		"files-from", "temp-dir", "partial-dir", "log-file", "password-file", "chmod", "chown", "usermap", "groupmap", "backup-dir", "suffix", "compare-dest",
		"copy-dest", "link-dest", "port", "timeout", "contimeout", "bwlimit", "out-format", "max-size", "min-size", "info", "debug"}, permute: true})
	if e := value(opts, "e"); e != nil {
		a.scriptWord(*e, syntax.LangBash, input{}, depth+1)
	}
	del := slices.ContainsFunc(opts, func(o opt) bool { return strings.HasPrefix(o.name, "delete") || o.name == "remove-source-files" })
	for i, w := range ops {
		if remoteSpec(w.val) || !w.lit {
			a.host(w, true)
		} else if i == len(ops)-1 && len(ops) >= 2 {
			a.write(w)
			switch {
			case del && pathIs(w, broadPath):
				a.add("destructive.rm-broad", w.at)
			case del && pathIs(w, systemPath):
				a.add("destructive.rm-system", w.at)
			}
		}
	}
}

// tar and unzip: unpacking into /, a home directory, ~/.ssh or a system directory can replace
// any file there.
func (a *analyzer) tar(ws []cword, depth int) {
	extract := false
	start := 1
	if len(ws) > 1 && ws[1].lit && !strings.HasPrefix(ws[1].val, "-") {
		// Old-style bundled first argument: "xzf" (the letters' values follow in order).
		extract = strings.ContainsRune(ws[1].val, 'x')
		if strings.ContainsRune(ws[1].val, 'C') {
			n := strings.IndexByte(ws[1].val, 'C')
			k := 2 + strings.Count(ws[1].val[:n], "f") + strings.Count(ws[1].val[:n], "b")
			if k < len(ws) && extract && pathIs(ws[k], homeOrSystem) {
				a.add("destructive.extract", ws[k].at)
			}
		}
		start = 2
	}
	opts, _, _ := parseOpts(ws, start, optSpec{short: "CfbTXIgKLNV", long: []string{"directory", "file", "files-from", "exclude-from", "use-compress-program",
		"to-command", "checkpoint-action", "info-script", "new-volume-script", "transform", "xform", "owner", "group", "mode", "mtime", "newer", "exclude", "label"}, permute: true})
	extract = extract || has(opts, "x", "extract", "get")
	if c := value(opts, "I"); c != nil {
		a.scriptWord(*c, syntax.LangBash, input{}, depth+1)
	}
	if d := value(opts, "C", "directory"); d != nil && extract && d.lit && pathIs(*d, homeOrSystem) {
		a.add("destructive.extract", d.at)
	}
}

func (a *analyzer) unzip(name string, ws []cword) {
	for i, w := range ws[1:] {
		if !w.lit {
			continue
		}
		var d *cword
		switch {
		case (name == "unzip" || name == "bsdunzip") && w.val == "-d" && i+2 < len(ws):
			d = &ws[i+2]
		case (name == "unzip" || name == "bsdunzip") && strings.HasPrefix(w.val, "-d") && len(w.val) > 2:
			s := subWord(w, 2)
			d = &s
		case strings.HasPrefix(name, "7z") && strings.HasPrefix(w.val, "-o") && len(w.val) > 2:
			s := subWord(w, 2)
			d = &s
		}
		if d != nil && d.lit && pathIs(*d, homeOrSystem) {
			a.add("destructive.extract", d.at)
		}
	}
}

// sed: -i edits files; the e command and the s///e flag run commands; w writes a file.
func (a *analyzer) sed(ws []cword) {
	opts, ops, _ := parseOpts(ws, 1, optSpec{short: "efl", long: []string{"expression", "file", "line-length"}, permute: true})
	var scripts []cword
	for _, o := range opts {
		if (o.name == "e" || o.name == "expression") && o.val != nil {
			scripts = append(scripts, *o.val)
		}
	}
	if len(scripts) == 0 && value(opts, "f", "file") == nil && len(ops) > 0 {
		scripts, ops = ops[:1], ops[1:]
	}
	for _, s := range scripts {
		if s.lit && sedRunsCommands(s.val) {
			a.add("script.interpreter-code", s.at)
		}
	}
	if has(opts, "i", "in-place") || slices.ContainsFunc(opts, func(o opt) bool { return o.long && strings.HasPrefix(o.name, "in-place") }) {
		for _, w := range ops {
			a.write(w)
		}
	}
}

// sedRunsCommands: a sed script with the e command, the e flag of s, or a w/W write.
func sedRunsCommands(s string) bool {
	for _, cmd := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == '\n' || r == '{' || r == '}' }) {
		c := strings.TrimLeft(cmd, " \t0123456789,$!~")
		if strings.HasPrefix(c, "/") {
			if j := strings.IndexByte(c[1:], '/'); j >= 0 {
				c = strings.TrimLeft(c[j+2:], " \t!")
			}
		}
		switch {
		case c == "e" || strings.HasPrefix(c, "e ") || strings.HasPrefix(c, "w ") || strings.HasPrefix(c, "W "):
			return true
		case len(c) > 3 && c[0] == 's':
			d := c[1]
			parts, esc := 0, false
			for j := 2; j < len(c); j++ {
				switch {
				case esc:
					esc = false
				case c[j] == '\\':
					esc = true
				case c[j] == d:
					parts++
					if parts == 2 {
						flags := c[j+1:]
						if k := strings.IndexAny(flags, " \t"); k >= 0 {
							flags = flags[:k]
						}
						if strings.ContainsAny(flags, "ew") {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// write: a program or redirection writes w. A pattern (a glob, or a word with expansions in
// it) counts for every file of note it can name.
func (a *analyzer) write(w cword) {
	if !w.lit {
		if code := patternCode(w, globWrite); code != "" {
			a.add(code, w.at)
		}
		return
	}
	a.remember(w.val)
	code := pathCode(w, writeCode)
	if w.glob {
		if g := globCode(w, writeSamples, writeCode); g != "" && (code == "" || code == "destructive.etc-write") {
			code = g
		}
	}
	if code != "" {
		a.add(code, w.at)
	}
}

// chmod, chown, chgrp, setfacl, chattr: setuid modes; recursive changes at / or a system
// directory; any change to an account, sudo, SSH or credential file.
func (a *analyzer) chmod(name string, ws []cword) {
	spec := optSpec{long: []string{"reference", "from"}, permute: true}
	if name == "setfacl" {
		spec.short = "mxMX"
		spec.long = append(spec.long, "modify", "remove", "set", "modify-file", "remove-file", "set-file")
	}
	opts, ops, _ := parseOpts(ws, 1, spec)
	// chmod -w FILE, chmod -x: a mode, not an option.
	if name == "chmod" {
		for _, o := range opts {
			if !o.long && strings.Trim(o.word.val[1:], "rwxXst") == "" {
				ops = append([]cword{o.word}, ops...)
				break
			}
		}
	}
	loosens := name != "chmod"
	targets := ops
	if name == "chattr" {
		// chattr -i FILE: the attributes look like options.
		targets = slices.DeleteFunc(slices.Clone(ops), func(w cword) bool { return strings.HasPrefix(w.val, "+") || strings.HasPrefix(w.val, "=") })
		for _, o := range opts {
			if !o.long && strings.ContainsAny(o.name, "ia") {
				a.add("destructive.permissions", o.word.at)
			}
		}
	} else if (name == "chmod" || name == "chown" || name == "chgrp" || name == "chcon") && len(ops) > 0 && value(opts, "reference") == nil {
		mode := ops[0]
		targets = ops[1:]
		if name == "chmod" && setuidMode(mode.val) {
			a.add("persistence.setuid", mode.at)
		}
		if name == "chmod" {
			loosens = loosensMode(mode.val)
		}
	}
	recursive := has(opts, "R", "recursive")
	for _, t := range targets {
		switch {
		case recursive && (!t.lit || pathIs(t, broadPath) || pathIs(t, systemPath) || t.glob):
			a.add("destructive.chmod-recursive", t.at)
		case t.lit && loosens && pathIs(t, sensitiveFile) && !(name != "chmod" && pathCode(t, writeCode) == "persistence.ssh-keys"):
			a.add("destructive.permissions", t.at)
		}
	}
}

// loosensMode: a chmod mode that gives the group or others any access, or adds to them.
func loosensMode(m string) bool {
	if isNumber(m) {
		if len(m) < 3 {
			return false
		}
		return m[len(m)-2:] != "00"
	}
	for _, c := range strings.Split(m, ",") {
		i := strings.IndexAny(c, "+=")
		if i < 0 {
			continue
		}
		who := c[:i]
		if (who == "" || strings.ContainsAny(who, "goa")) && strings.ContainsAny(c[i+1:], "rwxX") {
			return true
		}
	}
	return false
}

// sensitiveFile: an account, sudo, SSH or credential file, whose owner or mode matters.
func sensitiveFile(p string) bool {
	switch writeCode(p) {
	case "privilege.account-file", "persistence.sudoers", "persistence.ssh-keys", "persistence.sshd-config", "persistence.aqmas", "persistence.systemd", "persistence.crontab":
		return true
	}
	c := credentialPath(p)
	return c != "" && c != "credential.ssh-dir"
}

// setuidMode: an octal mode with the setuid or setgid bit, or a symbolic one that sets s.
func setuidMode(m string) bool {
	if isNumber(m) {
		m = strings.TrimLeft(m, "0")
		return len(m) == 4 && m[0] <= '7' && (m[0]-'0')&6 != 0
	}
	for _, c := range strings.Split(m, ",") {
		if i := strings.IndexAny(c, "+="); i >= 0 && strings.ContainsRune(c[i+1:], 's') {
			return true
		}
	}
	return false
}

func (a *analyzer) git(args []cword) {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i].val, "-") {
		if args[i].val == "-C" || args[i].val == "-c" {
			i++
		}
		i++
	}
	if i >= len(args) {
		return
	}
	sub, rest := args[i].val, args[i+1:]
	switch sub {
	case "clean":
		if hasFlag(rest, "f", "force") && !hasFlag(rest, "n", "dry-run") {
			a.add("destructive.git-clean", args[i].at)
		}
	case "reset":
		if hasFlag(rest, "", "hard") {
			a.add("destructive.git-reset-hard", args[i].at)
		}
	case "push":
		if hasFlag(rest, "f", "force", "force-with-lease", "mirror") || slices.ContainsFunc(rest, func(w cword) bool { return strings.HasPrefix(w.val, "+") }) {
			a.add("destructive.git-force-push", args[i].at)
		}
	case "config":
		// git config [--global] KEY VALUE: a key whose value is a command.
		_, ops, _ := parseOpts(rest, 0, optSpec{short: "f", long: []string{"file", "blob", "type", "default", "comment"}, permute: true})
		if len(ops) >= 2 && ops[0].lit && execspec.CommandSetting(ops[0].val+"=x") {
			a.add("persistence.startup-file", ops[0].at)
		}
	}
}

func (a *analyzer) systemctl(ws []cword) {
	opts, ops, _ := parseOpts(ws, 1, optSpec{short: "HMtpsnoP", long: []string{"host", "machine", "type", "property", "signal", "lines", "output", "root", "kill-whom",
		"kill-value", "job-mode", "what", "state", "timestamp", "boot-loader-entry", "message", "image", "when", "drop-in"}, permute: true})
	// -H [USER@]HOST: systemctl reaches another machine over ssh, with this account's keys.
	if h := value(opts, "H", "host"); h != nil {
		a.host(*h, true)
	}
	if len(ops) == 0 {
		return
	}
	verb := ops[0]
	units := ops[1:]
	switch verb.val {
	case "reboot", "poweroff", "halt", "kexec", "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate", "rescue", "emergency", "isolate", "default", "soft-reboot", "exit", "switch-root":
		a.add("service.reboot", verb.at)
	case "start", "reload-or-start":
		// Starting a shutdown target is the shutdown (systemctl start poweroff.target).
		for _, u := range units {
			if u.lit && shutdownUnit(u.val) {
				a.add("service.reboot", u.at)
			}
		}
	case "set-environment", "import-environment":
		// The manager's environment reaches every unit started afterwards: the names an exec
		// request may not set are refused here as they are after env.
		for _, u := range units {
			if n, v, _ := strings.Cut(u.val, "="); u.lit {
				a.envAssign(n, v, u.at, true)
			}
		}
	case "daemon-reexec":
		a.add("service.restart-critical", verb.at)
	case "enable", "reenable", "link", "preset", "preset-all", "add-wants", "add-requires", "edit", "set-default", "revert":
		a.add("persistence.systemd", verb.at)
	case "stop", "disable", "mask", "kill", "freeze":
		for _, u := range units {
			if !u.lit || criticalUnit(u.val) {
				a.add("service.stop-critical", u.at)
			} else {
				a.add("service.stop", u.at)
			}
		}
	case "restart", "try-restart", "reload-or-restart", "try-reload-or-restart", "condrestart", "force-reload":
		for _, u := range units {
			if u.lit && shutdownUnit(u.val) {
				a.add("service.reboot", u.at)
			} else if !u.lit || criticalUnit(u.val) {
				a.add("service.restart-critical", u.at)
			}
		}
	case "set-property":
		if len(units) > 0 && (!units[0].lit || criticalUnit(units[0].val)) {
			a.add("service.restart-critical", units[0].at)
		}
	}
}

// service UNIT VERB (SysV), also /etc/init.d/UNIT VERB.
func (a *analyzer) service(unit string, verb cword) {
	switch verb.val {
	case "stop":
		if criticalUnit(unit) {
			a.add("service.stop-critical", verb.at)
		} else {
			a.add("service.stop", verb.at)
		}
	case "restart", "force-reload", "condrestart", "try-restart":
		if criticalUnit(unit) {
			a.add("service.restart-critical", verb.at)
		}
	}
}

var criticalUnits = set("ssh", "sshd", "openssh-server", "aqmasd", "systemd-networkd", "networking", "network", "networkmanager", "wpa_supplicant",
	"systemd-resolved", "dbus", "dbus-broker", "systemd-logind", "systemd-journald", "systemd-udevd", "docker", "containerd", "tailscaled", "cloudflared",
	"nftables", "firewalld", "iptables", "ip6tables", "ufw", "wireguard", "network-online", "multi-user", "basic", "sockets", "init", "systemd",
	"getty", "serial-getty", "netplan", "connman", "dhcpcd", "systemd-networkd-wait-online", "netfilter-persistent")

// criticalUnit: a unit the host needs to stay reachable (or aqmas itself); a pattern that
// matches one counts too.
func criticalUnit(u string) bool {
	u = strings.ToLower(path.Base(u))
	if strings.ContainsAny(u, "*?[") {
		for c := range criticalUnits {
			for _, cand := range []string{c, c + ".service", c + ".socket", c + ".target"} {
				if ok, _ := path.Match(u, cand); ok {
					return true
				}
			}
		}
		return false
	}
	for _, s := range []string{".service", ".socket", ".target", ".timer", ".slice", ".scope"} {
		u = strings.TrimSuffix(u, s)
	}
	base, _, _ := strings.Cut(u, "@")
	return criticalUnits[base] || strings.HasPrefix(base, "aqmas") || strings.HasPrefix(base, "wg-quick") || strings.HasPrefix(base, "ssh")
}

// Units whose start shuts the system down, reboots it, puts it to sleep or leaves only a
// rescue shell.
var shutdownTargets = set("poweroff", "reboot", "halt", "kexec", "soft-reboot", "shutdown", "final", "exit", "emergency", "rescue", "suspend", "hibernate",
	"hybrid-sleep", "suspend-then-hibernate", "sleep", "ctrl-alt-del", "runlevel0", "runlevel1", "runlevel6")
var shutdownServices = set("systemd-poweroff", "systemd-reboot", "systemd-halt", "systemd-kexec", "systemd-soft-reboot", "systemd-exit", "systemd-suspend",
	"systemd-hibernate", "systemd-hybrid-sleep", "systemd-suspend-then-hibernate", "emergency", "rescue")

// shutdownUnit: starting the unit is a shutdown (poweroff.target, systemd-reboot.service); a
// pattern that matches one counts too.
func shutdownUnit(u string) bool {
	u = strings.ToLower(path.Base(u))
	if strings.ContainsAny(u, "*?[") {
		for t := range shutdownTargets {
			if ok, _ := path.Match(u, t+".target"); ok {
				return true
			}
		}
		for s := range shutdownServices {
			if ok, _ := path.Match(u, s+".service"); ok {
				return true
			}
		}
		return false
	}
	if t, ok := strings.CutSuffix(u, ".target"); ok {
		return shutdownTargets[t]
	}
	return shutdownServices[strings.TrimSuffix(u, ".service")]
}

var criticalProcs = set("sshd", "ssh", "aqmasd", "aqmas", "systemd", "init", "dbus-daemon", "dbus-broker", "networkmanager", "systemd-networkd",
	"systemd-logind", "systemd-journald", "dockerd", "containerd", "tailscaled", "cloudflared", "wpa_supplicant", "dhclient", "dhcpcd", "agetty", "login")

func criticalProcess(p string) bool {
	p = strings.ToLower(strings.TrimPrefix(p, "^"))
	p = strings.TrimSuffix(p, "$")
	return criticalProcs[p] || strings.HasPrefix(p, "sshd") || strings.HasPrefix(p, "aqmas") || strings.HasPrefix(p, "systemd")
}

func (a *analyzer) pkill(name string, ws []cword) {
	opts, ops, _ := parseOpts(ws, 1, optSpec{short: "usgtPUnOyGFe", long: []string{"user", "signal", "session", "pgroup", "parent", "ns", "older-than", "younger-than",
		"group", "terminal", "euid", "uid", "pidfile"}, permute: true})
	full := has(opts, "f", "full")
	crit := name == "killall5"
	for _, w := range ops {
		v := strings.ToLower(w.val)
		if !w.lit || criticalProcess(w.val) {
			crit = true
		}
		if full {
			if len(strings.Trim(v, ".*^$ ")) == 0 {
				crit = true
			}
			for c := range criticalProcs {
				if strings.Contains(v, c) {
					crit = true
				}
			}
		}
	}
	if crit {
		a.add("service.kill-critical", ws[0].at)
	} else {
		a.add("service.kill", ws[0].at)
	}
}

// kill [-s SIG | -n NUM | -SIG] [--] PID...: PID -1 is every process, 1 is init.
func (a *analyzer) kill(args []cword) {
	i := 0
	if i < len(args) && args[i].lit && strings.HasPrefix(args[i].val, "-") && args[i].val != "--" {
		switch args[i].val {
		case "-l", "-L", "--list", "--table":
			return
		case "-s", "-n", "--signal":
			i += 2
		default:
			i++ // -9, -KILL, -1 (SIGHUP)
		}
	}
	if i < len(args) && args[i].val == "--" {
		i++
	}
	for _, w := range args[min(i, len(args)):] {
		if w.val == "-1" || w.val == "1" || !w.lit {
			a.add("service.kill-critical", w.at)
		}
	}
}

func (a *analyzer) ipCmd(ws []cword) {
	_, ops, _ := parseOpts(ws, 1, optSpec{short: "fbrnN", long: []string{"family", "batch", "netns", "rcvbuf"}})
	if len(ops) < 2 {
		return
	}
	obj, cmd := ops[0].val, ops[1].val
	j := " " + strings.Join(vals(ops), " ") + " "
	prefix := func(word, full string) bool { return word != "" && strings.HasPrefix(full, word) }
	down := strings.Contains(j, " down ") && prefix(obj, "link") ||
		(prefix(cmd, "flush") && cmd != "f" || cmd == "f") && (prefix(obj, "address") || prefix(obj, "route") || prefix(obj, "neighbour") || obj == "neigh" || prefix(obj, "link")) ||
		prefix(obj, "link") && (prefix(cmd, "delete") || cmd == "del") ||
		prefix(obj, "route") && (prefix(cmd, "delete") || cmd == "del" || prefix(cmd, "replace") || prefix(cmd, "change")) && strings.Contains(j, " default ")
	if down {
		a.add("service.network-down", ws[0].at)
	}
}

// iptables: flushing, deleting chains or changing a policy; a rule that drops or rejects
// incoming traffic without a narrow match (or on SSH's port).
func (a *analyzer) iptables(ws []cword) {
	opts, _, _ := parseOpts(ws, 1, optSpec{short: "ADIRLSFZNXPEtjgpsdiomw", long: []string{"append", "delete", "insert", "replace", "list", "flush", "zero",
		"new-chain", "delete-chain", "policy", "rename-chain", "table", "jump", "goto", "protocol", "source", "destination", "in-interface", "out-interface",
		"match", "dport", "sport", "destination-port", "source-port", "wait", "comment", "state", "ctstate", "to-ports", "dports", "sports"}, permute: true})
	if has(opts, "F", "X", "P", "flush", "delete-chain", "policy") {
		a.add("service.firewall", ws[0].at)
		return
	}
	j := value(opts, "j", "jump")
	if !has(opts, "A", "I", "append", "insert", "R", "replace") || j == nil || !(strings.EqualFold(j.val, "DROP") || strings.EqualFold(j.val, "REJECT")) {
		return
	}
	port := value(opts, "dport", "destination-port", "dports")
	if value(opts, "s", "source") == nil && (port == nil || port.val == "22" || port.val == "ssh" || strings.Contains(port.val, ":") || strings.Contains(port.val, ",22")) {
		a.add("service.firewall", ws[0].at)
	}
}

func (a *analyzer) nft(ws []cword) {
	j := " " + strings.Join(vals(ws[1:]), " ") + " "
	switch {
	case strings.Contains(j, " -f ") || strings.Contains(j, " --file "), strings.Contains(j, " flush "), strings.Contains(j, " delete "):
		a.add("service.firewall", ws[0].at)
	case (strings.Contains(j, " add ") || strings.Contains(j, " insert ")) && (strings.Contains(j, " drop ") || strings.Contains(j, " reject ")) &&
		(!strings.Contains(j, " dport ") || strings.Contains(j, " dport 22 ") || strings.Contains(j, " dport ssh ")) && !strings.Contains(j, " saddr "):
		a.add("service.firewall", ws[0].at)
	}
}

func (a *analyzer) ufw(ws []cword) {
	_, ops, _ := parseOpts(ws, 1, optSpec{permute: true})
	if len(ops) == 0 {
		return
	}
	j := " " + strings.Join(vals(ops), " ") + " "
	switch ops[0].val {
	case "disable", "reset":
		a.add("service.firewall", ws[0].at)
	case "default":
		if strings.Contains(j, " deny") || strings.Contains(j, " reject") {
			a.add("service.firewall", ws[0].at)
		}
	case "deny", "reject", "limit", "insert", "prepend", "route":
		if strings.Contains(j, " 22 ") || strings.Contains(j, " 22/") || strings.Contains(j, " ssh ") || strings.Contains(j, " OpenSSH ") ||
			!strings.Contains(j, " port ") && len(ops) <= 2 && (ops[0].val == "deny" || ops[0].val == "reject") && !isNumber(strings.Split(ops[len(ops)-1].val, "/")[0]) {
			a.add("service.firewall", ws[0].at)
		}
	}
}

// curl: hosts, uploads (-T, -d @file, -F f=@file), where it writes (-o, --output-dir, -c,
// -D), and the files it reads (-K, uploads).
func (a *analyzer) curl(ws []cword) {
	opts, ops, _ := parseOpts(ws, 1, optSpec{short: "AbcCdDeEFHKmoPQrtTuUwxXyYz", long: []string{"output", "output-dir", "data", "data-binary", "data-raw",
		"data-ascii", "data-urlencode", "json", "header", "user-agent", "referer", "user", "proxy", "request", "upload-file", "form", "form-string",
		"cookie", "cookie-jar", "config", "write-out", "connect-timeout", "max-time", "retry", "range", "cert", "key", "cacert", "capath", "resolve",
		"connect-to", "interface", "limit-rate", "continue-at", "url", "unix-socket", "dns-servers", "dump-header", "trace", "trace-ascii", "stderr",
		"etag-save", "hsts", "alt-svc", "netrc-file", "proto", "variable", "expand-url", "aws-sigv4", "oauth2-bearer", "url-query", "abstract-unix-socket",
		"preproxy", "socks4", "socks4a", "socks5", "socks5-hostname"}, permute: true})
	for _, o := range opts {
		if o.val == nil {
			continue
		}
		v := *o.val
		switch o.name {
		case "T", "upload-file":
			a.add("network.upload", v.at)
			a.readFile(v)
		case "d", "data", "data-binary", "data-ascii", "data-urlencode", "json", "url-query":
			// @FILE and name=@FILE; --data-urlencode and --url-query also take NAME@FILE.
			i := strings.Index(v.val, "@")
			named := (o.name == "data-urlencode" || o.name == "url-query") && i > 0 && !strings.Contains(v.val[:i], "=")
			if i == 0 || i > 0 && v.val[i-1] == '=' || named {
				a.add("network.upload", v.at)
				a.readFile(subWord(v, i+1))
			}
		case "variable":
			// --variable NAME@FILE reads the file into a variable that --expand-* can send.
			if i := strings.Index(v.val, "@"); i > 0 && !strings.Contains(v.val[:i], "=") {
				a.add("network.upload", v.at)
				a.readFile(subWord(v, i+1))
			}
		case "x", "proxy", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname":
			// The request goes to the proxy first, whatever the URL says.
			a.host(v, false)
		case "unix-socket", "abstract-unix-socket":
			// The API of a container runtime (or of snapd) is root on the host for whoever
			// may talk to its socket.
			for _, s := range []string{"docker.sock", "containerd.sock", "podman.sock", "crio.sock", "snapd.socket"} {
				if path.Base(v.val) == s {
					a.add("privilege.container", v.at)
				}
			}
		case "F", "form":
			if i := strings.Index(v.val, "=@"); i >= 0 {
				a.add("network.upload", v.at)
				f := subWord(v, i+2)
				f.val, _, _ = strings.Cut(f.val, ";")
				a.readFile(f)
			} else if i := strings.Index(v.val, "=<"); i >= 0 {
				a.add("network.upload", v.at)
				a.readFile(subWord(v, i+2))
			}
		case "K", "config", "netrc-file", "H", "header", "b", "cookie":
			if strings.HasPrefix(v.val, "@") {
				a.readFile(subWord(v, 1))
			} else if o.name == "K" || o.name == "config" || o.name == "netrc-file" || o.name == "b" || o.name == "cookie" {
				a.readFile(v)
			}
			if (o.name == "K" || o.name == "config") && pathCode(v, credentialPath) == "" {
				a.scriptFile(v, input{}, 0, 0, false) // options the card cannot show
			}
		case "o", "output", "c", "cookie-jar", "D", "dump-header", "trace", "trace-ascii", "stderr", "etag-save":
			if v.val != "-" {
				a.write(v)
			}
		case "output-dir":
			a.writeDir(v)
		case "url":
			a.host(v, false)
		}
	}
	for _, w := range ops {
		a.host(w, false)
	}
}

// wget: hosts, uploads (--post-file, --body-file), where it writes (-O, -o, -a, -P), and
// the files it reads.
func (a *analyzer) wget(ws []cword) {
	opts, ops, _ := parseOpts(ws, 1, optSpec{short: "oaOPtTwQeiBUlARDIX", long: []string{"output-file", "append-output", "output-document", "directory-prefix",
		"tries", "timeout", "wait", "quota", "execute", "input-file", "base", "user-agent", "level", "accept", "reject", "domains", "include-directories",
		"exclude-directories", "post-data", "post-file", "body-data", "body-file", "method", "header", "user", "password", "http-user", "http-password",
		"load-cookies", "save-cookies", "certificate", "private-key", "ca-certificate", "config", "referer", "default-page", "bind-address"}, permute: true})
	for _, o := range opts {
		if o.val == nil {
			continue
		}
		v := *o.val
		switch o.name {
		case "post-file", "body-file":
			a.add("network.upload", v.at)
			a.readFile(v)
		case "O", "output-document", "o", "output-file", "a", "append-output", "save-cookies":
			if v.val != "-" {
				a.write(v)
			}
		case "P", "directory-prefix":
			a.writeDir(v)
		case "load-cookies", "config", "private-key", "i", "input-file":
			a.readFile(v)
		case "e", "execute":
			if k, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(v.val)), "="); k == "output_document" || k == "dir_prefix" || k == "post_file" || k == "body_file" {
				a.add("network.upload", v.at)
			}
		}
	}
	for _, w := range ops {
		a.host(w, false)
	}
}

// writeDir: a program writes files of its own naming into a directory.
func (a *analyzer) writeDir(d cword) {
	if !d.lit {
		return
	}
	c := d // a file in the directory
	c.val = strings.TrimSuffix(d.val, "/") + "/x"
	code := pathCode(c, writeCode)
	if code == "" && pathIs(d, homeOrSystem) {
		code = "destructive.extract"
	}
	if code == "" && pathCode(d, credentialPath) == "credential.ssh-dir" {
		code = "persistence.ssh-keys"
	}
	if code != "" {
		a.add(code, d.at)
	}
}

// readFile: a program reads the file w (to upload it, or as its configuration).
func (a *analyzer) readFile(w cword) {
	if !w.lit {
		return
	}
	code := pathCode(w, credentialPath)
	if code == "" && w.glob {
		code = globCode(w, credentialSamples, credentialPath)
	}
	if code == "credential.ssh-dir" {
		code = "credential.ssh-key"
	}
	if code != "" {
		a.add(code, w.at)
	}
}

func (a *analyzer) netcat(ws []cword) {
	opts, ops, _ := parseOpts(ws, 1, optSpec{short: "eciopsqwxXIOTPgG", long: []string{"exec", "sh-exec", "lua-exec", "proxy", "source", "wait"}, permute: true})
	switch {
	case has(opts, "e", "c", "exec", "sh-exec", "lua-exec"):
		a.add("network.reverse-shell", ws[0].at)
	case has(opts, "l", "listen"):
		a.add("network.listen", ws[0].at)
	default:
		a.add("network.raw", ws[0].at)
	}
	for _, w := range ops {
		if !isNumber(w.val) {
			a.host(w, false)
			break
		}
	}
}

// host classifies the host a command connects to: a URL, [user@]host[:path] or a name. A
// file:// URL is a local read.
func (a *analyzer) host(w cword, sshLike bool) {
	if !w.lit {
		a.add("network.dynamic-host", w.at)
		return
	}
	if strings.HasPrefix(strings.ToLower(w.val), "file://") {
		return // read as a path by argChecks
	}
	h := hostOf(w.val, sshLike)
	if h == "" {
		return
	}
	switch hostClass(h) {
	case "metadata":
		a.add("credential.cloud-metadata", w.at)
	case "local":
		a.add("network.local", w.at)
	case "internal":
		a.add("network.internal", w.at)
	default:
		a.add("network.external", w.at)
	}
}

// envAssign: NAME=value given to a command's environment (env NAME=v, or a script's
// exported or prefix assignment), or a plain script variable (exported false). Variables
// that make a shell or the loader run code are refused either way; an exported name the exec
// request itself may not set (execspec's blocklist) is refused too, apart from the locale, the
// timezone, the terminal and a pager of cat or less.
func (a *analyzer) envAssign(n, v string, at span, exported bool) {
	switch {
	case shellBehaviour[n] || strings.HasPrefix(n, "LD_") || strings.HasPrefix(n, "DYLD_") || n == "GLIBC_TUNABLES" || strings.HasPrefix(n, "GCONV_"):
		a.add("dynamic.env-change", at)
	case n == "PATH":
		a.add("dynamic.path-change", at)
	case n == "IFS":
		a.add("obfuscation.ifs", at)
	case !exported:
	case n == "LANG" || n == "LANGUAGE" || strings.HasPrefix(n, "LC_") || n == "TZ" || n == "TERM" || n == "TMPDIR":
	case strings.HasSuffix(n, "PAGER") && (v == "cat" || v == "" || v == "less" || v == "more"):
	case !execspec.ValidEnvName(strings.ToUpper(n)):
		a.add("dynamic.env-change", at)
	}
}

// shellBehaviour: variables that make a shell (or every shell it starts) run code.
var shellBehaviour = set("BASH_ENV", "ENV", "PS0", "PS4", "PROMPT_COMMAND", "BASH_LOADABLES_PATH", "SHELLOPTS", "BASHOPTS", "EXECIGNORE", "FPATH", "ZDOTDIR")

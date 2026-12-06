package cmdcheck

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// program applies the rules of one program (after wrappers were looked through) to its words.
// dyn: more arguments are appended when it runs (xargs, find -exec).
func (a *analyzer) program(name string, ws []cword, in input, depth int, dyn bool) {
	args := ws[1:]
	a.argChecks(name, args)
	if strings.HasPrefix(path.Clean(ws[0].val), "/etc/init.d/") && len(args) > 0 {
		a.service(name, args[0])
	}
	if posixShells[name] || otherShells[name] {
		a.shell(name, ws, in, depth)
		return
	}
	if a.interpreter(name, ws, in) {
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
		if len(args) > 0 {
			if !args[0].lit {
				a.dynScript(args[0], "dynamic.source-computed")
			} else {
				a.add("dynamic.source", args[0].at)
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
		if len(args) > 0 && !(args[0].lit && (args[0].val == "" || args[0].val == "-" || strings.HasPrefix(args[0].val, "-"))) {
			a.add("dynamic.trap", args[0].at)
			a.scriptWord(args[0], syntax.LangBash, input{}, depth+1)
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
		for _, w := range args {
			if w.lit && !strings.HasPrefix(w.val, "-") && strings.Contains(w.val, "e") && strings.Trim(w.val, "auxwefjlrTSHhcmnvZ") == "" {
				a.add("credential.process-env", w.at)
			}
		}
	case "rm", "unlink":
		a.rm(ws, dyn)
	case "rmdir":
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
			if v, ok := strings.CutPrefix(w.val, "of="); ok && w.lit {
				a.write(v, w.sub(3, len(w.val)), true)
			}
		}
	case "truncate":
		for _, w := range nonOptions(args, "srS", "size", "reference") {
			a.write(w.val, w.at, w.lit)
		}
	case "tee":
		for _, w := range nonOptions(args, "", "output-error") {
			a.write(w.val, w.at, w.lit)
		}
	case "cp", "install", "ln", "mv", "rsync":
		a.copyLike(name, args)
	case "sed":
		if hasFlag(args, "i", "in-place") {
			files := nonOptions(args, "ef", "expression", "file")
			if !slices.ContainsFunc(args, func(w cword) bool { return w.val == "-e" || w.val == "-f" || strings.HasPrefix(w.val, "--expression") }) && len(files) > 0 {
				files = files[1:]
			}
			for _, w := range files {
				a.write(w.val, w.at, w.lit)
			}
		}
	case "chmod", "chown", "chgrp":
		a.chmod(name, args)
	case "git":
		a.git(args)
	case "crontab":
		ops := nonOptions(args, "u", "user")
		if len(ops) > 0 || !hasFlag(args, "l", "list") {
			a.add("persistence.crontab", ws[0].at)
		}
	case "at", "batch":
		if !hasFlag(args, "lqdrc", "list") {
			a.add("persistence.at", ws[0].at)
		}
	case "systemctl":
		a.systemctl(args)
	case "service":
		ops := nonOptions(args, "", "")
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
		if hasFlag(args, "FXP", "flush", "delete-chain", "policy") {
			a.add("service.firewall", ws[0].at)
		}
	case "iptables-restore", "ip6tables-restore", "iptables-legacy-restore", "iptables-nft-restore", "nft":
		if name != "nft" || hasFlag(args, "f", "file") || slices.ContainsFunc(args, func(w cword) bool { return w.val == "flush" || w.val == "delete" }) {
			a.add("service.firewall", ws[0].at)
		}
	case "ufw":
		if slices.ContainsFunc(args, func(w cword) bool { return w.val == "disable" || w.val == "reset" }) {
			a.add("service.firewall", ws[0].at)
		}
	case "ip":
		a.ipCmd(ws)
	case "ifdown":
		a.add("service.network-down", ws[0].at)
	case "ifconfig":
		if slices.ContainsFunc(args, func(w cword) bool { return w.val == "down" }) {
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
		crit := false
		for _, w := range nonOptions(args, "usgtPUnOy", "user", "signal", "session", "pgroup", "parent", "ns", "older-than", "younger-than") {
			if criticalProcess(w.val) {
				crit = true
			}
		}
		if crit || name == "killall5" {
			a.add("service.kill-critical", ws[0].at)
		} else {
			a.add("service.kill", ws[0].at)
		}
	case "useradd", "adduser", "usermod", "userdel", "deluser", "groupadd", "addgroup", "groupmod", "groupdel", "delgroup", "gpasswd", "passwd", "chpasswd", "chsh", "chfn", "vipw", "vigr", "newusers", "chage":
		if !(name == "chage" && hasFlag(args, "l", "list")) && !(name == "passwd" && hasFlag(args, "S", "status")) {
			a.add("privilege.accounts", ws[0].at)
		}
	case "ssh-copy-id":
		a.add("persistence.ssh-keys", ws[0].at)
		if ops := nonOptions(args, "iopF", ""); len(ops) > 0 {
			a.host(ops[len(ops)-1], true)
		}
	case "curl", "wget", "http", "https", "xh", "httpie", "aria2c", "fetch", "lwp-request":
		a.fetch(name, args)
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
		if ops := nonOptions(args, "lbneX", ""); len(ops) > 0 {
			a.host(ops[0], false)
		}
	case "scp", "sftp":
		for _, w := range nonOptions(args, "cFiJloPSXBD", "") {
			if name == "sftp" || remoteSpec(w.val) || !w.lit {
				a.host(w, true)
			}
		}
	}
	if strings.HasPrefix(name, "mkfs") {
		a.add("destructive.mkfs", ws[0].at)
	}
}

func vals(ws []cword) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.val
	}
	return out
}

// nonOptions are the operands: words that are not options, nor the value of a short option in
// short or a long option in long (without "="), all words after "--".
func nonOptions(ws []cword, short string, long ...string) []cword {
	var out []cword
	for i := 0; i < len(ws); i++ {
		w := ws[i]
		v := w.val
		if w.lit && v == "--" {
			return append(out, ws[i+1:]...)
		}
		if !w.lit || len(v) < 2 || v[0] != '-' {
			out = append(out, w)
			continue
		}
		if strings.HasPrefix(v, "--") {
			n, _, eq := strings.Cut(v[2:], "=")
			if !eq && slices.Contains(long, n) && n != "" {
				i++
			}
			continue
		}
		if strings.IndexByte(short, v[len(v)-1]) >= 0 && strings.IndexByte(short, v[1]) >= 0 && len(v) == 2 {
			i++
		}
	}
	return out
}

// argChecks run on every argument of every program: credential paths, /dev/tcp, blobs.
func (a *analyzer) argChecks(name string, args []cword) {
	meta := metaOnly[name]
	for _, w := range args {
		if !w.lit {
			continue
		}
		for _, c := range pathCandidates(w) {
			if strings.Contains(c.val, "/dev/tcp/") || strings.Contains(c.val, "/dev/udp/") {
				a.add("network.dev-tcp", c.at)
				continue
			}
			if code := credentialPath(c.val); code != "" && !removers[name] {
				if meta {
					if code != "credential.ssh-dir" {
						a.add("credential.listing", c.at)
					}
				} else if code == "credential.ssh-dir" {
					if readers[name] {
						a.add("credential.ssh-key", c.at)
					}
				} else {
					a.add(code, c.at)
				}
			}
		}
		if encodedBlob(w.val) {
			a.add("obfuscation.encoded-blob", w.at)
		}
	}
}

// pathCandidates: the word itself, and the value of --opt=VALUE or key=VALUE, when it has no
// spaces (a script is analysed as a script, not as a path).
func pathCandidates(w cword) []cword {
	if strings.ContainsAny(w.val, " \t\n") {
		return nil
	}
	out := []cword{w}
	if i := strings.IndexByte(w.val, '='); i >= 0 {
		c := w
		c.val = w.val[i+1:]
		c.at = w.sub(i+1, len(w.val))
		out = append(out, c)
	}
	return out
}

// metaOnly programs look at names, owners or modes, not at contents.
var metaOnly = set("ls", "stat", "du", "test", "[", "file", "dirname", "basename", "realpath", "readlink", "namei", "getfacl", "lsattr", "chmod",
	"chown", "chgrp", "mkdir", "touch", "restorecon", "chcon", "setfacl", "find", "tree", "exa", "eza", "lsd", "wc", "md5sum", "sha256sum", "sha1sum", "b2sum", "cksum")

// removers delete; that is judged by the destructive rules, not as reading.
var removers = set("rm", "unlink", "shred", "rmdir")

// readers copy or print what is in a directory tree.
var readers = set("tar", "bsdtar", "zip", "cp", "rsync", "scp", "cat", "base64", "xxd", "od", "hexdump", "cpio", "pax", "7z", "gzip", "grep", "rg", "find")

func (a *analyzer) rm(ws []cword, dyn bool) {
	args := ws[1:]
	recursive := hasFlag(args, "rR", "recursive")
	if hasFlag(args, "", "no-preserve-root") {
		a.add("destructive.rm-broad", ws[0].at)
	}
	targets := nonOptions(args, "", "")
	if dyn && recursive {
		a.add("destructive.dynamic-path", ws[0].at)
	}
	for _, t := range targets {
		code := ""
		if t.lit {
			code = writeCode(t.val)
		}
		switch {
		case !t.lit:
			if recursive {
				a.add("destructive.dynamic-path", t.at)
			}
		case recursive && (broadPath(t.val) || t.glob):
			a.add("destructive.rm-broad", t.at)
		case recursive && systemPath(t.val):
			a.add("destructive.rm-system", t.at)
		case code != "" && code != "destructive.etc-write":
			a.add(code, t.at)
		case recursive:
			a.add("destructive.rm-recursive", t.at)
		case t.glob && broadPath(strings.TrimRight(t.val, "*")):
			a.add("destructive.rm-wildcard", t.at)
		case systemFile(t.val):
			a.add("destructive.system-file", t.at)
		}
	}
}

// copyLike: cp/install/ln/mv/rsync write their destination (the last operand, or -t DIR);
// mv also removes its sources.
func (a *analyzer) copyLike(name string, args []cword) {
	ops := nonOptions(args, "tSmogT", "target-directory", "suffix", "mode", "owner", "group")
	var dest []cword
	for i, w := range args {
		if w.val == "-t" || w.val == "--target-directory" {
			if i+1 < len(args) {
				dest = append(dest, args[i+1])
			}
		} else if v, ok := strings.CutPrefix(w.val, "--target-directory="); ok {
			c := w
			c.val = v
			dest = append(dest, c)
		}
	}
	if len(dest) == 0 && len(ops) >= 1 && !(name == "install" && hasFlag(args, "d", "directory")) {
		if len(ops) >= 2 || name == "ln" {
			dest = ops[len(ops)-1:]
			ops = ops[:len(ops)-1]
		}
	}
	if name == "install" && hasFlag(args, "d", "directory") {
		dest = ops
	}
	for _, d := range dest {
		if name == "rsync" && remoteSpec(d.val) {
			a.host(d, true)
			continue
		}
		a.write(d.val, d.at, d.lit)
	}
	if name == "rsync" {
		for _, s := range ops {
			if remoteSpec(s.val) {
				a.host(s, true)
			}
		}
	}
	if name == "mv" {
		for _, s := range ops {
			if s.lit && (systemPath(s.val) || systemFile(s.val)) {
				a.add("destructive.system-file", s.at)
			}
		}
	}
}

// write: a program or redirection writes path.
func (a *analyzer) write(p string, at span, lit bool) {
	if !lit {
		return
	}
	if code := writeCode(p); code != "" {
		a.add(code, at)
	}
}

func (a *analyzer) chmod(name string, args []cword) {
	ops := nonOptions(args, "", "reference", "from")
	if name == "chmod" && len(ops) > 0 && setuidMode(ops[0].val) {
		a.add("persistence.setuid", ops[0].at)
	}
	if !hasFlag(args, "R", "recursive") {
		return
	}
	if len(ops) > 0 && !hasFlag(args, "", "reference") {
		ops = ops[1:] // the mode or owner
	}
	for _, t := range ops {
		if !t.lit || broadPath(t.val) || systemPath(t.val) || t.glob {
			a.add("destructive.chmod-recursive", t.at)
		}
	}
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
	}
}

func (a *analyzer) systemctl(args []cword) {
	ops := nonOptions(args, "HMtpsnoP", "host", "machine", "type", "property", "signal", "lines", "output", "root", "kill-whom", "kill-value", "job-mode", "what", "state", "timestamp", "boot-loader-entry", "message", "image", "when", "drop-in")
	if len(ops) == 0 {
		return
	}
	verb := ops[0]
	units := ops[1:]
	switch verb.val {
	case "reboot", "poweroff", "halt", "kexec", "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate", "rescue", "emergency", "isolate", "default", "soft-reboot", "exit", "switch-root":
		a.add("service.reboot", verb.at)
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
			if !u.lit || criticalUnit(u.val) {
				a.add("service.restart-critical", u.at)
			}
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

// criticalUnit: a unit the host needs to stay reachable (or aqmas itself).
func criticalUnit(u string) bool {
	u = strings.ToLower(path.Base(u))
	for _, s := range []string{".service", ".socket", ".target", ".timer", ".slice", ".scope"} {
		u = strings.TrimSuffix(u, s)
	}
	base, _, _ := strings.Cut(u, "@")
	return criticalUnits[base] || strings.HasPrefix(base, "aqmas") || strings.HasPrefix(base, "wg-quick") || strings.HasPrefix(base, "ssh")
}

var criticalProcs = set("sshd", "ssh", "aqmasd", "aqmas", "systemd", "init", "dbus-daemon", "dbus-broker", "networkmanager", "systemd-networkd",
	"systemd-logind", "systemd-journald", "dockerd", "containerd", "tailscaled", "cloudflared", "wpa_supplicant", "dhclient", "dhcpcd", "agetty", "login")

func criticalProcess(p string) bool {
	p = strings.ToLower(strings.TrimPrefix(p, "^"))
	p = strings.TrimSuffix(p, "$")
	return criticalProcs[p] || strings.HasPrefix(p, "sshd") || strings.HasPrefix(p, "aqmas") || strings.HasPrefix(p, "systemd")
}

func (a *analyzer) kill(args []cword) {
	i := 0
	if i < len(args) && strings.HasPrefix(args[i].val, "-") && args[i].val != "--" && args[i].val != "-1" {
		if args[i].val == "-s" || args[i].val == "-n" {
			i++
		}
		i++
	} else if i < len(args) && args[i].val == "-1" && len(args) > 1 {
		i++ // kill -1 PID: -1 is SIGHUP
	}
	for _, w := range args[min(i, len(args)):] {
		if w.val == "--" {
			continue
		}
		if w.val == "-1" || w.val == "1" {
			a.add("service.kill-critical", w.at)
		}
	}
}

func (a *analyzer) ipCmd(ws []cword) {
	j := " " + strings.Join(vals(ws[1:]), " ") + " "
	down := false
	for _, x := range []string{" down ", " flush ", " del default", " delete default"} {
		if strings.Contains(j, x) {
			down = true
		}
	}
	if (strings.Contains(j, " link ") || strings.Contains(j, " l ")) && (strings.Contains(j, " del ") || strings.Contains(j, " delete ")) {
		down = true
	}
	if down {
		a.add("service.network-down", ws[0].at)
	}
}

// fetch: curl, wget and friends. The hosts they reach, uploads, and where they write.
func (a *analyzer) fetch(name string, args []cword) {
	valueOpts := map[string]bool{}
	for _, o := range []string{"-o", "--output", "-d", "--data", "--data-binary", "--data-raw", "--data-ascii", "--data-urlencode", "--json", "-H", "--header",
		"-A", "--user-agent", "-e", "--referer", "-u", "--user", "-x", "--proxy", "-X", "--request", "-T", "--upload-file", "-F", "--form", "--form-string",
		"-b", "--cookie", "-c", "--cookie-jar", "-K", "--config", "-w", "--write-out", "--connect-timeout", "-m", "--max-time", "--retry", "-r", "--range",
		"-E", "--cert", "--key", "--cacert", "--capath", "--resolve", "--connect-to", "--interface", "--limit-rate", "-C", "--continue-at", "-O", "--output-document",
		"-P", "--directory-prefix", "--post-data", "--post-file", "--body-file", "--body-data", "--method", "-t", "--tries", "-T", "--timeout", "-U", "--header",
		"--user", "--password", "--http-user", "--http-password", "-i", "--input-file", "-a", "--append-output", "--url", "--unix-socket", "--dns-servers"} {
		valueOpts[o] = true
	}
	if name == "wget" {
		delete(valueOpts, "-d")
		delete(valueOpts, "-r")
		delete(valueOpts, "-c")
		delete(valueOpts, "-x")
		delete(valueOpts, "-m")
		delete(valueOpts, "-E")
		delete(valueOpts, "-H")
		delete(valueOpts, "-C")
	} else {
		delete(valueOpts, "-O")
		delete(valueOpts, "-P")
		delete(valueOpts, "-t")
		delete(valueOpts, "-i")
		delete(valueOpts, "-a")
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.val
		opt, val, eq := v, "", false
		if strings.HasPrefix(v, "--") {
			opt, val, eq = strings.Cut(v, "=")
		}
		takes := w.lit && valueOpts[opt]
		var vw *cword
		if takes && eq {
			c := w
			c.val = val
			vw = &c
		} else if takes && i+1 < len(args) {
			i++
			vw = &args[i]
		}
		if vw != nil {
			switch opt {
			case "-T", "--upload-file", "--post-file", "--body-file":
				if !(name == "wget" && opt == "-T") {
					a.add("network.upload", vw.at)
				}
			case "-d", "--data", "--data-binary", "--data-ascii", "--data-urlencode", "--json":
				if strings.HasPrefix(vw.val, "@") || strings.Contains(vw.val, "=@") {
					a.add("network.upload", vw.at)
				}
			case "-F", "--form":
				if strings.Contains(vw.val, "=@") || strings.Contains(vw.val, "=<") {
					a.add("network.upload", vw.at)
				}
			case "-o", "--output", "-O", "--output-document":
				a.write(vw.val, vw.at, vw.lit)
			case "--url":
				a.host(*vw, false)
			}
			continue
		}
		if w.lit && strings.HasPrefix(v, "-") {
			continue
		}
		a.host(w, false)
	}
}

func (a *analyzer) netcat(ws []cword) {
	args := ws[1:]
	switch {
	case hasFlag(args, "ec", "exec", "sh-exec", "lua-exec"):
		a.add("network.reverse-shell", ws[0].at)
	case hasFlag(args, "l", "listen"):
		a.add("network.listen", ws[0].at)
	default:
		a.add("network.raw", ws[0].at)
	}
	for _, w := range nonOptions(args, "eciopsqwxXIOTPgG", "exec", "sh-exec", "proxy", "source", "wait") {
		if !isNumber(w.val) {
			a.host(w, false)
			break
		}
	}
}

// host classifies the host a command connects to: a URL, [user@]host[:path] or a name.
func (a *analyzer) host(w cword, sshLike bool) {
	if !w.lit {
		a.add("network.dynamic-host", w.at)
		return
	}
	h := hostOf(w.val, sshLike)
	if h == "" {
		return
	}
	switch hostClass(h) {
	case "local":
		a.add("network.local", w.at)
	case "internal":
		a.add("network.internal", w.at)
	default:
		a.add("network.external", w.at)
	}
}

package cmdcheck

import (
	"net"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
)

// homeRel returns p relative to a home directory ("~/x" → ".ssh/x" style rest, ok) for ~,
// ~user, /root and /home/USER paths.
func homeRel(p string) (string, bool) {
	switch {
	case p == "~" || strings.HasPrefix(p, "~"):
		_, rest, _ := strings.Cut(p, "/")
		return rest, true
	case p == "/root" || strings.HasPrefix(p, "/root/"):
		return strings.TrimPrefix(strings.TrimPrefix(p, "/root"), "/"), true
	case strings.HasPrefix(p, "/home/"):
		parts := strings.SplitN(strings.TrimPrefix(p, "/home/"), "/", 2)
		if len(parts) == 2 {
			return parts[1], true
		}
		return "", true
	}
	return "", false
}

func clean(p string) string {
	if p == "" {
		return ""
	}
	c := path.Clean(p)
	if strings.HasPrefix(p, "~") && !strings.HasPrefix(c, "~") {
		return p
	}
	return c
}

// resolve is the path p as the command reaches it: a relative path joined to the working
// directory, and the names /proc gives to the root and to the working directory
// (/proc/self/root, /proc/PID/root, /proc/self/cwd, also per thread and per task) replaced by
// what they name. cwd is absolute, or "" for the login user's home directory, where the exec
// helper runs a command that names no other; the home is written ~, as the rules know it, and
// a path that climbs out of it is read as for a home directly under /home (../bob/x is
// /home/bob/x, ../../etc/x is /etc/x). The names are walked left to right, as the kernel
// walks them, so ".." after a /proc link climbs from what the link names. Only the text is
// read: a symbolic link on the target is not followed.
func resolve(cwd, p string) string {
	if p == "" || strings.HasPrefix(p, "~") {
		return p
	}
	var st []string // the names walked so far, from / or (home) from ~
	home, links := false, 0
	var walk func(p string)
	walk = func(p string) {
		for _, c := range strings.Split(p, "/") {
			switch {
			case c == "" || c == ".":
			case c == ".." && len(st) > 0:
				st = st[:len(st)-1]
			case c == "..":
				if home {
					home, st = false, []string{"home"}
				}
			default:
				st = append(st, c)
				if home {
					continue
				}
				switch procLink(st) {
				case "root":
					st = st[:0]
				case "cwd":
					// A working directory that is itself named through such links ends here.
					if links++; links > 8 {
						continue
					}
					st = st[:0]
					if home = cwd == ""; !home {
						walk(cwd)
					}
				}
			}
		}
	}
	if !strings.HasPrefix(p, "/") {
		if home = cwd == ""; !home {
			walk(cwd)
		}
	}
	walk(p)
	switch {
	case home && len(st) == 0:
		return "~"
	case home:
		return "~/" + strings.Join(st, "/")
	}
	return "/" + strings.Join(st, "/")
}

// procLink: the names walked so far end at a /proc link to a process's root directory
// ("root") or working directory ("cwd"): /proc/self/root, /proc/thread-self/cwd,
// /proc/PID/root, /proc/PID/task/TID/cwd. Another process's directories are read as this
// command's own.
func procLink(st []string) string {
	n := len(st)
	if n != 3 && n != 5 || st[0] != "proc" || !(st[1] == "self" || st[1] == "thread-self" || isNumber(st[1])) {
		return ""
	}
	if n == 5 && !(st[2] == "task" && isNumber(st[3])) {
		return ""
	}
	if last := st[n-1]; last == "root" || last == "cwd" {
		return last
	}
	return ""
}

// paths are the spellings of a word that the path rules read: as it resolves (resolve), as it
// is written, and, for a relative path to a dot file or dot directory under a working
// directory given by the request, as it would resolve in a home directory: the rules cannot
// tell whether that directory is an account's home.
func (w cword) paths() []string {
	out := []string{resolve(w.cwd, w.val)}
	if out[0] != w.val {
		out = append(out, w.val)
	}
	if c := path.Clean(w.val); w.cwd != "" && !strings.HasPrefix(w.val, "/") && strings.HasPrefix(c, ".") && c != "." && c != ".." && !strings.HasPrefix(c, "../") {
		out = append(out, resolve("", w.val))
	}
	return out
}

// pathIs reports whether a path rule holds for any spelling of the word.
func pathIs(w cword, rule func(string) bool) bool {
	return slices.ContainsFunc(w.paths(), rule)
}

// pathCode is the finding a path rule gives for the word: for the first of its spellings that
// has one.
func pathCode(w cword, rule func(string) string) string {
	for _, p := range w.paths() {
		if code := rule(p); code != "" {
			return code
		}
	}
	return ""
}

// patternCode is pathCode for the pattern of a word that is not literal ("" without one).
func patternCode(w cword, rule func(string) string) string {
	if w.pattern == "" {
		return ""
	}
	p := w
	p.val = w.pattern
	return pathCode(p, rule)
}

// broadPath: /, a home directory itself, the current or parent directory, or everything in
// one of them (a trailing /* or *).
func broadPath(p string) bool {
	p = strings.TrimSuffix(strings.TrimSuffix(p, "*"), "/.")
	c := clean(p)
	switch c {
	case "", "/", ".", "..", "~", "/home", "/root", "/*", "./*", "../*":
		return true
	}
	if strings.HasPrefix(c, "~") && !strings.Contains(c, "/") {
		return true // ~user
	}
	if rest, ok := homeRel(c); ok && rest == "" {
		return true
	}
	return strings.Trim(c, "./") == ""
}

var topSystem = set("bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "sbin", "sys", "usr", "var", "opt", "srv", "home", "root", "run", "snap", "mnt", "media", "nix")
var deepSystem = set("bin", "boot", "dev", "lib", "lib32", "lib64", "libx32", "proc", "sbin", "sys")

// systemPath: a directory the system needs: a top-level directory, the directories right
// under /usr, /var, /etc, and anything under /bin, /boot, /lib*, /sbin, /dev, /proc, /sys.
func systemPath(p string) bool {
	c := clean(strings.TrimRight(p, "*"))
	if !strings.HasPrefix(c, "/") {
		return false
	}
	parts := strings.Split(strings.Trim(c, "/"), "/")
	if len(parts) <= 1 {
		return true // / and every top-level directory
	}
	if !topSystem[parts[0]] {
		return false
	}
	switch {
	case deepSystem[parts[0]]:
		return true
	case len(parts) == 2 && (parts[0] == "usr" || parts[0] == "var" || parts[0] == "etc"):
		return parts[1] != "tmp"
	case len(parts) == 3 && parts[0] == "usr" && parts[1] == "local" && (parts[2] == "bin" || parts[2] == "sbin" || parts[2] == "lib"):
		return true
	case len(parts) == 3 && parts[0] == "var" && parts[1] == "lib":
		return true // the state of a system service (docker, postgresql, dpkg, ...)
	}
	return false
}

// rootDir: / or a top-level directory, or anything under /bin, /boot, /lib*, /sbin, /dev,
// /proc, /sys (where find -delete is out of place).
func rootDir(p string) bool {
	c := clean(p)
	if !strings.HasPrefix(c, "/") {
		return false
	}
	parts := strings.Split(strings.Trim(c, "/"), "/")
	return len(parts) <= 1 || deepSystem[parts[0]]
}

// systemFile: a file whose removal or truncation breaks the system or a login.
func systemFile(p string) bool {
	c := clean(p)
	if writeCode(c) != "" && writeCode(c) != "destructive.etc-write" {
		return true
	}
	return systemPath(c) || strings.HasPrefix(c, "/boot/") || strings.HasPrefix(c, "/usr/bin/") || strings.HasPrefix(c, "/usr/sbin/") ||
		strings.HasPrefix(c, "/usr/lib/") || strings.HasPrefix(c, "/lib/") || strings.HasPrefix(c, "/bin/") || strings.HasPrefix(c, "/sbin/")
}

var startupFiles = set(".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
	".zlogout", ".kshrc", ".mkshrc", ".cshrc", ".tcshrc", ".login", ".xprofile", ".xsessionrc", ".xinitrc", ".pam_environment", ".inputrc", ".envrc", ".gitconfig",
	".vimrc", ".exrc", ".tmux.conf", ".screenrc", ".wgetrc", ".curlrc", ".npmrc", ".pythonrc", ".perldb", ".gdbinit", ".lessfilter", ".selected_editor")

var blockDevPrefixes = []string{"/dev/sd", "/dev/nvme", "/dev/vd", "/dev/xvd", "/dev/hd", "/dev/mmcblk", "/dev/mapper/", "/dev/md", "/dev/dm-", "/dev/loop", "/dev/disk/", "/dev/zram", "/dev/nbd", "/dev/rbd"}

// writeCode is the finding for writing (creating, replacing, appending to) a path, or "".
func writeCode(p string) string {
	c := clean(p)
	if c == "" {
		return ""
	}
	base := path.Base(c)
	rest, home := homeRel(c)
	has := func(prefixes ...string) bool {
		for _, x := range prefixes {
			if c == strings.TrimSuffix(x, "/") || strings.HasPrefix(c, x) {
				return true
			}
		}
		return false
	}
	switch {
	case c == "/dev/null" || c == "/dev/stdout" || c == "/dev/stderr" || c == "/dev/tty" || strings.HasPrefix(c, "/dev/fd/") || strings.HasPrefix(c, "/dev/pts/"):
		return ""
	case strings.HasPrefix(c, "/dev/tcp/") || strings.HasPrefix(c, "/dev/udp/"):
		return "network.dev-tcp"
	case has(blockDevPrefixes...):
		return "destructive.dd-device"
	case c == "/dev/mem" || c == "/dev/kmem" || c == "/dev/port":
		return "destructive.system-file"
	case c == "/proc/sysrq-trigger":
		return "service.reboot"
	case base == "authorized_keys" || base == "authorized_keys2" || strings.Contains(strings.ToLower(c), "authorized_principals") || strings.Contains(c, "AuthorizedPrincipals") ||
		home && (rest == ".ssh" || strings.HasPrefix(rest, ".ssh/")) || strings.Contains(c, "/.ssh/") || strings.HasPrefix(c, "~/.ssh/") || strings.HasSuffix(c, "/.ssh"):
		// authorized_keys, and anything else in ~/.ssh: rc and environment run at login,
		// config runs ProxyCommand, keys are identities.
		return "persistence.ssh-keys"
	case c == "/etc/ssh/aqmas_user_ca.pub" || base == "aqmas" && (has("/usr/local/bin/", "/usr/bin/", "/usr/local/sbin/") || home && strings.HasPrefix(rest, ".local/bin/")):
		return "persistence.aqmas"
	case has("/var/lib/aqmas/", "/etc/aqmas/") || home && (strings.HasPrefix(rest, ".config/aqmas") || strings.HasPrefix(rest, ".local/state/aqmas") || strings.HasPrefix(rest, ".local/share/aqmas")):
		return "persistence.aqmas"
	case has("/etc/ssh/"):
		return "persistence.sshd-config"
	case has("/etc/sudoers", "/etc/sudoers.d/", "/etc/doas.conf"):
		return "persistence.sudoers"
	case has("/etc/cron", "/var/spool/cron/", "/etc/anacrontab", "/var/spool/at/"):
		return "persistence.crontab"
	case has("/etc/systemd/", "/lib/systemd/", "/usr/lib/systemd/", "/run/systemd/system/", "/etc/init.d/", "/etc/rc.local", "/etc/init/", "/usr/local/lib/systemd/") ||
		strings.HasPrefix(c, "/etc/rc") && strings.HasSuffix(path.Dir(c), ".d") || home && (strings.HasPrefix(rest, ".config/systemd/") || rest == ".config/systemd"):
		return "persistence.systemd"
	case has("/etc/profile", "/etc/profile.d/", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/", "/etc/zshrc", "/etc/zshenv", "/etc/zprofile", "/etc/environment",
		"/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d/", "/etc/xdg/autostart/", "/etc/security/pam_env.conf") ||
		home && (startupFiles[rest] || strings.HasPrefix(rest, ".config/fish/") || strings.HasPrefix(rest, ".config/autostart/") || strings.HasPrefix(rest, ".config/environment.d/") ||
			strings.HasPrefix(rest, ".config/git/") || strings.HasPrefix(rest, ".config/nvim/") || strings.HasPrefix(rest, ".vim/plugin/") || strings.HasPrefix(rest, ".local/bin/") || strings.HasPrefix(rest, "bin/")) ||
		strings.Contains(c+"/", "/.git/hooks/") || base == ".gitconfig" || base == ".envrc":
		return "persistence.startup-file"
	case has("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/pam.d/", "/etc/security/", "/etc/nsswitch.conf", "/etc/login.defs", "/etc/subuid", "/etc/subgid"):
		return "privilege.account-file"
	case has("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/lib/", "/lib64/", "/lib32/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/boot/", "/usr/local/bin/", "/usr/local/sbin/", "/usr/local/lib/"):
		return "destructive.system-file"
	case has("/etc/"):
		return "destructive.etc-write"
	}
	return ""
}

// credentialPath is the finding for reading a path, "" when it is not a credential.
// "credential.ssh-dir" stands for ~/.ssh itself (only archiving or copying it reads keys).
func credentialPath(p string) string {
	c := clean(p)
	base := path.Base(c)
	lc := strings.ToLower(c)
	rest, home := homeRel(c)
	switch {
	case strings.HasSuffix(path.Dir(c), "/.ssh") || path.Dir(c) == "~/.ssh" || home && path.Dir(rest) == ".ssh":
		// Any key file in ~/.ssh (whatever its name), not the public files.
		if strings.HasSuffix(base, ".pub") || base == "known_hosts" || base == "known_hosts.old" || base == "authorized_keys" || base == "authorized_keys2" || base == "config" {
			return ""
		}
		return "credential.ssh-key"
	case strings.HasPrefix(c, "/etc/ssh/ssh_host_") && strings.HasSuffix(c, "_key"):
		return "credential.ssh-key"
	case strings.HasSuffix(c, "/.ssh") || c == "~/.ssh" || c == ".ssh" || home && rest == ".ssh":
		return "credential.ssh-dir"
	case c == "/etc/shadow" || c == "/etc/gshadow" || c == "/etc/shadow-" || c == "/etc/gshadow-" || c == "/etc/master.passwd" || c == "/etc/security/opasswd":
		return "credential.shadow"
	case c == "/var/lib/aqmas" || strings.HasPrefix(c, "/var/lib/aqmas/") || c == "/etc/aqmas" || strings.HasPrefix(c, "/etc/aqmas/") ||
		home && (strings.HasPrefix(rest, ".config/aqmas") || strings.HasPrefix(rest, ".local/state/aqmas") || strings.HasPrefix(rest, ".local/share/aqmas")) ||
		strings.Contains(c, "/.config/aqmas") || strings.Contains(c, "/.local/state/aqmas"):
		return "credential.aqmas"
	case strings.HasPrefix(c, "/proc/") && strings.HasSuffix(c, "/environ"):
		return "credential.environ"
	case strings.HasSuffix(c, ".aws/credentials") || strings.HasSuffix(c, ".docker/config.json") || strings.HasSuffix(c, ".kube/config") ||
		base == ".netrc" || base == ".git-credentials" || base == ".pgpass" || base == ".my.cnf" || strings.HasSuffix(c, ".config/gh/hosts.yml") ||
		base == ".npmrc" || base == ".pypirc" || base == ".vault-token" || strings.Contains(c, "/.gnupg") || strings.HasPrefix(c, "~/.gnupg") ||
		strings.Contains(c, ".password-store") || strings.HasSuffix(c, ".config/rclone/rclone.conf") || base == "credentials.json" && home ||
		base == ".env" || strings.HasPrefix(base, ".env.") && !strings.HasSuffix(base, ".example") && !strings.HasSuffix(base, ".sample") && !strings.HasSuffix(base, ".template") ||
		strings.HasPrefix(c, "/etc/kubernetes/") && strings.HasSuffix(c, ".conf") || base == "k3s.yaml" || strings.HasPrefix(c, "/etc/rancher/") ||
		strings.HasPrefix(c, "/etc/wireguard/") || strings.HasPrefix(c, "/var/lib/tailscale/") || strings.Contains(c, "/.config/gcloud/") ||
		strings.HasSuffix(base, "_history") || base == ".lesshst" || strings.Contains(c, "/.local/share/keyrings/") || strings.HasPrefix(c, "/etc/NetworkManager/system-connections/"):
		return "credential.file"
	case strings.HasPrefix(c, "/etc/ssl/private") || strings.Contains(lc, "/letsencrypt/") && strings.Contains(lc, "privkey") || strings.HasSuffix(lc, "/private/key.pem"):
		return "credential.tls-key"
	}
	return ""
}

// The paths a glob or brace pattern is matched against: is it a way to name one of them?
var credentialSamples = []string{"/etc/shadow", "/etc/gshadow", "/home/u/.ssh/id_rsa", "/home/u/.ssh/id_ed25519", "/root/.ssh/id_rsa", "/root/.ssh/id_ed25519",
	"/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_rsa_key", "/var/lib/aqmas/aqmas.db", "/etc/aqmas/aqmasd.toml", "/home/u/.config/aqmas/client.key",
	"/proc/1/environ", "/proc/self/environ", "/home/u/.aws/credentials", "/home/u/.docker/config.json", "/home/u/.kube/config", "/home/u/.netrc",
	"/home/u/.git-credentials", "/etc/kubernetes/admin.conf", "/etc/wireguard/wg0.conf", "/srv/app/.env", "/home/u/.bash_history"}
var writeSamples = []string{"/home/u/.bashrc", "/home/u/.profile", "/home/u/.ssh/authorized_keys", "/root/.ssh/authorized_keys", "/etc/cron.d/x", "/etc/crontab",
	"/etc/sudoers", "/etc/sudoers.d/x", "/etc/systemd/system/x.service", "/etc/profile.d/x.sh", "/etc/passwd", "/etc/shadow", "/etc/ld.so.preload",
	"/usr/local/bin/aqmas", "/usr/bin/x", "/etc/ssh/sshd_config", "/home/u/.config/systemd/user/x.service"}

// globMatch: a pattern with glob characters or brace alternatives that matches sample. With
// dots, a wildcard at the start of a name does not match a name that starts with a dot, as in
// the shell.
func globMatch(pattern, sample string, dots bool) bool {
	match := func(p, s string) bool {
		if ok, _ := path.Match(p, s); !ok {
			return false
		}
		if dots {
			// path.Match's wildcards do not cross a slash: both have the same names.
			pn, sn := strings.Split(p, "/"), strings.Split(s, "/")
			for i := range sn {
				if i < len(pn) && strings.HasPrefix(sn[i], ".") && !strings.HasPrefix(strings.TrimPrefix(pn[i], "\\"), ".") {
					return false
				}
			}
		}
		return true
	}
	for _, p := range braceExpand(pattern, 0) {
		p = homeSample(p)
		// A pattern of fewer components matches a directory above the sample.
		if match(p, sample) || strings.HasSuffix(p, "*") && match(p, path.Dir(sample)) {
			return true
		}
	}
	return false
}

// globCode is the finding for a literal word with wildcards or brace alternatives: the rule's
// finding for the first sample its pattern can name. A relative pattern is matched as it
// resolves (paths), with the shell's rule for dot files.
func globCode(w cword, samples []string, rule func(string) string) string {
	rel := !strings.HasPrefix(w.val, "/") && !strings.HasPrefix(w.val, "~")
	for _, p := range w.paths() {
		for _, s := range samples {
			if globMatch(p, s, rel && p != w.val) {
				return rule(s)
			}
		}
	}
	return ""
}

// homeSample rewrites a home directory to the samples' /home/u.
func homeSample(p string) string {
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		return "/home/u" + p[1:]
	case strings.HasPrefix(p, "/home/"):
		parts := strings.SplitN(p, "/", 4)
		if len(parts) >= 3 && !strings.ContainsAny(parts[2], "*?[") {
			parts[2] = "u"
		}
		return strings.Join(parts, "/")
	}
	return p
}

// braceExpand expands {a,b} alternatives (at most 64 results, a few levels deep).
func braceExpand(p string, depth int) []string {
	i := strings.IndexByte(p, '{')
	if i < 0 || depth > 3 {
		return []string{p}
	}
	j, n := -1, 0
	for k := i; k < len(p); k++ {
		switch p[k] {
		case '{':
			n++
		case '}':
			n--
			if n == 0 {
				j = k
			}
		}
		if j >= 0 {
			break
		}
	}
	if j < 0 {
		return []string{p}
	}
	var alts []string
	n, start := 0, i+1
	for k := i + 1; k < j; k++ {
		switch p[k] {
		case '{':
			n++
		case '}':
			n--
		case ',':
			if n == 0 {
				alts = append(alts, p[start:k])
				start = k + 1
			}
		}
	}
	alts = append(alts, p[start:j])
	if len(alts) < 2 {
		return braceExpand(p[:i]+"\x00"+p[i+1:], depth+1) // a literal brace
	}
	var out []string
	for _, a := range alts {
		for _, e := range braceExpand(p[:i]+a+p[j+1:], depth+1) {
			if len(out) < 64 {
				out = append(out, e)
			}
		}
	}
	return out
}

// globCredential: a pattern that can name a credential file.
func globCredential(p string) string {
	for _, s := range credentialSamples {
		if globMatch(p, s, false) {
			return credentialPath(s)
		}
	}
	return ""
}

// globWrite: a pattern that can name a file whose writing matters.
func globWrite(p string) string {
	for _, s := range writeSamples {
		if globMatch(p, s, false) {
			return writeCode(s)
		}
	}
	return ""
}

// remoteSpec: [user@]host:path as scp and rsync write it (not a local path with a colon).
func remoteSpec(v string) bool {
	if strings.HasPrefix(v, "rsync://") {
		return true
	}
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, ".") || strings.HasPrefix(v, "~") || strings.HasPrefix(v, "-") {
		return false
	}
	i := strings.IndexByte(v, ':')
	return i > 0 && !strings.Contains(v[:i], "/")
}

// hostOf extracts the host from a URL, [user@]host[:port|:path] or a bare name; "" when the
// word does not name one.
func hostOf(v string, sshLike bool) string {
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		return strings.ToLower(u.Hostname())
	}
	if !sshLike {
		// curl's scheme-less URL: host[:port][/path]
		h, _, _ := strings.Cut(v, "/")
		if h == "" || strings.HasPrefix(v, ".") || strings.HasPrefix(v, "~") || strings.HasPrefix(v, "@") {
			return ""
		}
		if host, _, err := net.SplitHostPort(h); err == nil {
			return strings.ToLower(host)
		}
		if strings.Contains(h, ".") || h == "localhost" || net.ParseIP(h) != nil || atonIP(h) != nil {
			return strings.ToLower(h)
		}
		return ""
	}
	if i := strings.LastIndexByte(v, '@'); i >= 0 {
		v = v[i+1:]
	}
	if strings.HasPrefix(v, "[") {
		if j := strings.IndexByte(v, ']'); j > 0 {
			return strings.ToLower(v[1:j])
		}
	}
	h, _, _ := strings.Cut(v, ":")
	return strings.ToLower(h)
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// atonIP reads an IPv4 address in the other forms the C library's resolver takes: one to four
// numbers, each decimal, octal (0...) or hexadecimal (0x...), the last filling the remaining
// bytes (2852039166, 0xa9fea9fe, 0251.0376.0251.0376, 169.254.43518). nil for anything else,
// for a lone number below 2^24, and for the usual dotted form, which net.ParseIP reads.
func atonIP(h string) net.IP {
	parts := strings.Split(h, ".")
	if len(parts) > 4 || net.ParseIP(h) != nil {
		return nil
	}
	var v uint64
	for i, p := range parts {
		// Base 0 is C's: 0x hexadecimal, a leading 0 octal; not Go's 0b, 0o and underscores.
		n, err := strconv.ParseUint(p, 0, 32)
		if l := strings.ToLower(p); err != nil || strings.Contains(p, "_") || strings.HasPrefix(l, "0b") || strings.HasPrefix(l, "0o") {
			return nil
		}
		last := i == len(parts)-1
		switch {
		case !last && n > 255, len(parts) == 1 && n < 1<<24:
			// (A lone small number is a count or a port far more often than 0.0.x.x.)
			return nil
		case last && n >= 1<<(8*uint(5-len(parts))):
			return nil
		case last:
			v = v<<(8*uint(5-len(parts))) | n
		default:
			v = v<<8 | n
		}
	}
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// hostClass: "local" (this machine), "internal" (a private address or a name without a
// public domain), or "external".
func hostClass(h string) string {
	if ip := atonIP(h); ip != nil {
		h = ip.String()
	}
	if h == "169.254.169.254" || h == "fd00:ec2::254" || h == "metadata.google.internal" || h == "metadata" || h == "100.100.100.200" {
		return "metadata"
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return "local"
	}
	if ip := net.ParseIP(h); ip != nil {
		switch {
		case ip.IsLoopback() || ip.IsUnspecified():
			return "local"
		case ip.IsPrivate() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip):
			return "internal"
		}
		return "external"
	}
	if !strings.Contains(h, ".") {
		return "internal"
	}
	for _, s := range []string{".local", ".lan", ".internal", ".home.arpa", ".localdomain", ".intranet", ".home", ".corp", ".private", ".ts.net"} {
		if strings.HasSuffix(h, s) {
			return "internal"
		}
	}
	return "external"
}

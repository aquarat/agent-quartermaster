package cmdcheck

import (
	"net"
	"net/url"
	"path"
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
	case len(parts) == 3 && parts[0] == "var" && parts[1] == "lib" && (parts[2] == "dpkg" || parts[2] == "rpm" || parts[2] == "apt" || parts[2] == "systemd"):
		return true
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

var startupFiles = set(".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".kshrc",
	".mkshrc", ".cshrc", ".tcshrc", ".login", ".xprofile", ".xsessionrc", ".pam_environment", ".inputrc", ".envrc")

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
	case base == "authorized_keys" || base == "authorized_keys2" || strings.Contains(strings.ToLower(c), "authorized_principals") || strings.Contains(c, "AuthorizedPrincipals"):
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
		home && (startupFiles[rest] || strings.HasPrefix(rest, ".config/fish/") || strings.HasPrefix(rest, ".config/autostart/") || strings.HasPrefix(rest, ".config/environment.d/")):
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
	case strings.HasPrefix(base, "id_") && strings.HasSuffix(path.Dir(c), ".ssh") && !strings.HasSuffix(base, ".pub"),
		strings.HasPrefix(c, "/etc/ssh/ssh_host_") && strings.HasSuffix(c, "_key"):
		return "credential.ssh-key"
	case strings.HasSuffix(c, "/.ssh") || c == "~/.ssh" || home && rest == ".ssh":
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
		strings.Contains(c, ".password-store") || strings.HasSuffix(c, ".config/rclone/rclone.conf") || base == "credentials.json" && home:
		return "credential.file"
	case strings.HasPrefix(c, "/etc/ssl/private") || strings.Contains(lc, "/letsencrypt/") && strings.Contains(lc, "privkey") || strings.HasSuffix(lc, "/private/key.pem"):
		return "credential.tls-key"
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
		if strings.Contains(h, ".") || h == "localhost" || net.ParseIP(h) != nil {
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

// hostClass: "local" (this machine), "internal" (a private address or a name without a
// public domain), or "external".
func hostClass(h string) string {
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

package bastion

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// service returns the values of every key in the [Service] section of a unit file.
func service(t *testing.T, file string) map[string][]string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	out, section := map[string][]string{}, ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			section = line
		case section == "[Service]":
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("%s: not a setting: %q", file, line)
			}
			out[k] = append(out[k], v)
		}
	}
	return out
}

// The tunnel connector is the one process on the bastion that talks to the Internet side of
// the approval page. Its unit never runs it as root (a process of uid 0 without capabilities
// still reads root's files and is root to the service manager): it has an unprivileged
// account of its own and gets its configuration and tunnel credentials from systemd, so the
// files stay root's. The configuration example names the credentials where that unit puts
// them.
func TestTunnelUnitRunsUnprivileged(t *testing.T) {
	const unit = "cloudflared-aqmas.service"
	s := service(t, unit)
	one := func(key string) string {
		t.Helper()
		if len(s[key]) != 1 {
			t.Fatalf("%s: %d %s= lines, want one", unit, len(s[key]), key)
		}
		return s[key][0]
	}
	if user := one("User"); user == "root" || user == "0" || !regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`).MatchString(user) {
		t.Fatalf("%s runs as %q", unit, user)
	}
	if one("DynamicUser") != "yes" || one("NoNewPrivileges") != "yes" || one("CapabilityBoundingSet") != "" || one("AmbientCapabilities") != "" {
		t.Fatalf("%s: the account is not a dynamic one without privileges", unit)
	}
	// Everything it reads from /etc/cloudflared arrives as a credential.
	creds := map[string]string{}
	for _, v := range s["LoadCredential"] {
		name, path, ok := strings.Cut(v, ":")
		if !ok || !strings.HasPrefix(path, "/etc/cloudflared/") {
			t.Fatalf("%s: LoadCredential=%s", unit, v)
		}
		creds[name] = path
	}
	start := one("ExecStart")
	if strings.Contains(start, "/etc/") {
		t.Fatalf("%s: ExecStart reads a file the account cannot open: %s", unit, start)
	}
	m := regexp.MustCompile(` --config %d/(\S+) `).FindStringSubmatch(start)
	if m == nil || creds[m[1]] != "/etc/cloudflared/aqmas.yml" {
		t.Fatalf("%s: the configuration is not the credential made from aqmas.yml: %s", unit, start)
	}
	example, err := os.ReadFile("cloudflared-aqmas.yml.example")
	if err != nil {
		t.Fatal(err)
	}
	m = regexp.MustCompile(`(?m)^credentials-file: /run/credentials/([^/\s]+)/(\S+)$`).FindStringSubmatch(string(example))
	if m == nil || m[1] != unit || creds[m[2]] != "/etc/cloudflared/aqmas.json" {
		t.Fatalf("the example's credentials-file is not a credential of %s: %v", unit, m)
	}
}

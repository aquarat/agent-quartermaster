package config

import (
	"strings"
	"testing"
)

func TestProposalLocked(t *testing.T) {
	old, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	ok := func(f func(*Config)) []string {
		c, _ := Parse([]byte(example))
		f(c)
		return ProposalLocked(old, c)
	}
	for name, f := range map[string]func(*Config){
		"targets": func(c *Config) { c.Targets = c.Targets[:1] },
		"ttl":     func(c *Config) { c.TTL.MaxSeconds++ },
		"linear":  func(c *Config) { c.Linear.HostCallsPerHour = 2000 },
		"zones": func(c *Config) {
			c.Cloudflare.Zones = append(c.Cloudflare.Zones, CFObject{Name: "example.com", ID: strings.Repeat("a", 32)})
		},
	} {
		if got := ok(f); got != nil {
			t.Errorf("%s: %v", name, got)
		}
	}
	for want, f := range map[string]func(*Config){
		"public_base_url":             func(c *Config) { c.PublicBaseURL = "https://other.example.com" },
		"[ntfy]":                      func(c *Config) { c.Ntfy.TopicURL = "https://ntfy.example.com/x" },
		"[apns]":                      func(c *Config) { c.APNS.File = "/keys/other" },
		"cloudflare.api_base":         func(c *Config) { c.Cloudflare.APIBase = "https://evil.example.com" },
		"cloudflare.proxy_token_file": func(c *Config) { c.Cloudflare.ProxyTokenFile = "/var/lib/aqmas/db" },
		"[access]":                    func(c *Config) { c.Access.AUD = "x" },
		"data_dir":                    func(c *Config) { c.DataDir = "/tmp" },
		"another setting": func(c *Config) {
			c.ListenAgent += "x"
			c.ListenAgent = old.ListenAgent
			c.Vetting.Socket = ""
			c.Seal.Required = !old.Seal.Required
		},
	} {
		got := ok(f)
		if want == "another setting" {
			if len(got) == 0 {
				t.Errorf("%s: nothing", want)
			}
			continue
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s: %v", want, got)
		}
	}
	// Live is not part of it.
	c, _ := Parse([]byte(example))
	c.Live()
	if ProposalLocked(old, c) != nil {
		t.Fatal("Live")
	}
}

// Review findings (decision 261206-160000-01): root@<bastion> is reserved with or without exec,
// no alias takes the bastion's address while exec is on, and aqmasd's helper is reserved in
// every spelling.
func TestBastionReservations(t *testing.T) {
	base := func(exec bool) *Config {
		c, err := Parse([]byte(example))
		if err != nil {
			t.Fatal(err)
		}
		c.Bastion = Bastion{Name: "bastion", Address: "192.0.2.10", Port: 22, AdminUser: "alice", HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGilJAtWZP1K8q90h5+KBdPRC0+wBFVVtHkOZQLmI9jB", Exec: exec}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, exec := range []bool{false, true} {
		c := base(exec)
		c.Targets = append(c.Targets, Target{Name: "forge", Address: "192.0.2.51", Port: 2222, Users: []string{"git"}, PrincipalOverride: "root@bastion"})
		if c.Validate() == nil {
			t.Errorf("exec=%t: a target issuing root@bastion", exec)
		}
	}
	c := base(true)
	c.Targets[0].Aliases = []string{"192.0.2.10"}
	if c.Validate() == nil {
		t.Error("an alias of the bastion's address")
	}
	for _, h := range []string{"/usr/local/bin//aqmasd", "/usr/local/bin/./aqmasd", "/opt/aqmasd"} {
		c := base(false)
		c.Targets[0].ExecHelper = h
		if c.Validate() == nil {
			t.Errorf("helper %s", h)
		}
	}
}

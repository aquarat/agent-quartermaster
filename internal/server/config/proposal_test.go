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
		"targets":    func(c *Config) { c.Targets = c.Targets[:1] },
		"ttl":        func(c *Config) { c.TTL.MaxSeconds++ },
		"owner_name": func(c *Config) { c.OwnerName = "x" },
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

package main

import (
	"slices"
	"testing"
)

// The Cloudflare item's path is the first argument of every cf subcommand, or --item PATH
// (decision 261205-093808-01 item 9).
func TestTakeItem(t *testing.T) {
	for _, c := range []struct {
		in   []string
		item string
		rest []string
	}{
		{[]string{"acme/cloudflare/main", "cf.dns.edit", "zone=a"}, "acme/cloudflare/main", []string{"cf.dns.edit", "zone=a"}},
		{[]string{"cf.dns.edit", "zone=a"}, "", []string{"cf.dns.edit", "zone=a"}},
		{[]string{"GET", "/zones"}, "", []string{"GET", "/zones"}},
		{[]string{"acme/cloudflare/main", "GET", "/zones/x/y"}, "acme/cloudflare/main", []string{"GET", "/zones/x/y"}},
		{[]string{"GET", "zones/x/y"}, "", []string{"GET", "zones/x/y"}},
		{[]string{"--item", "a/b/c", "cf.read"}, "a/b/c", []string{"cf.read"}},
		{[]string{"cf.read", "--item=a/b/c", "--ttl", "1h"}, "a/b/c", []string{"cf.read", "--ttl", "1h"}},
		{[]string{"a/b/c", "--item", "a/b/c", "list"}, "a/b/c", []string{"list"}},
		{[]string{"--request", "cf.read", "--", "env", "--item", "x"}, "", []string{"--request", "cf.read", "--", "env", "--item", "x"}},
	} {
		item, rest, err := takeItem(c.in)
		if err != nil || item != c.item || !slices.Equal(rest, c.rest) {
			t.Errorf("%q: %q %q %v", c.in, item, rest, err)
		}
	}
	for _, bad := range [][]string{{"a/b/c", "--item", "x/y/z"}, {"--item", "/zones"}, {"--item"}, {"--item=Acme/x/y"}} {
		if _, _, err := takeItem(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

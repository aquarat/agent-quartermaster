//go:build interop

package server

import (
	"log"
	"net/url"
	"os"
)

// Interop binaries (test/interop, built with -tags interop) reach the fake Cloudflare API on
// a loopback address given in AQMASD_CLOUDFLARE_TEST_BASE (the API root, ending in
// /client/v4) for a configuration made on the approval page. Release builds never carry
// this file.
func init() {
	cfTestBase = func() string {
		b := os.Getenv("AQMASD_CLOUDFLARE_TEST_BASE")
		if b == "" {
			return ""
		}
		u, err := url.Parse(b)
		if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" && u.Hostname() != "localhost") {
			log.Fatalf("AQMASD_CLOUDFLARE_TEST_BASE must be a loopback http:// URL")
		}
		return b
	}
}

//go:build interop

package server

import (
	"log"
	"net/url"
	"os"
)

// Interop binaries (test/interop, built with -tags interop) reach the fake Linear on a
// loopback address given in AQMASD_LINEAR_TEST_ENDPOINT. Release builds never carry this file.
func init() {
	linTestEndpoint = func() string {
		e := os.Getenv("AQMASD_LINEAR_TEST_ENDPOINT")
		if e == "" {
			return ""
		}
		u, err := url.Parse(e)
		if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") {
			log.Fatalf("AQMASD_LINEAR_TEST_ENDPOINT must be a loopback http:// URL")
		}
		return e
	}
}

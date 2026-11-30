//go:build interop

package server

import (
	"log"
	"os"
)

// Interop binaries (test/interop, built with -tags interop) reach the fake GitHub on a
// loopback address given in AQMASD_GITHUB_TEST_BASE. Release builds never carry this file.
func init() {
	ghTestBase = func() string {
		b := os.Getenv("AQMASD_GITHUB_TEST_BASE")
		if b == "" {
			return ""
		}
		if !ghValidBase(b) {
			log.Fatalf("AQMASD_GITHUB_TEST_BASE must be a loopback http:// URL")
		}
		return b
	}
}

//go:build !linux

package vet

import (
	"errors"
	"net"
)

// peerUID is not available here: the vetting service runs on Linux only, and refuses every
// connection elsewhere.
func peerUID(net.Conn) (int, error) {
	return -1, errors.New("peer credentials are only checked on Linux")
}

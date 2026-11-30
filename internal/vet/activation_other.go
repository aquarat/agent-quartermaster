//go:build !unix

package vet

import "net"

func activationListeners() ([]net.Listener, error) { return nil, nil }

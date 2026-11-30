//go:build unix

package vet

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// activationListeners takes over the sockets systemd created for the service (socket
// activation: LISTEN_PID, LISTEN_FDS, LISTEN_FDNAMES, descriptors from 3). It returns nil when
// the service was not started that way. The variables are removed so that nothing the service
// starts inherits them.
func activationListeners() ([]net.Listener, error) {
	pidText, fdsText, namesText := os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS"), os.Getenv("LISTEN_FDNAMES")
	// Never passed on, whether they were meant for this process or not.
	for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		os.Unsetenv(k)
	}
	pid, err := strconv.Atoi(pidText)
	if err != nil || pid != os.Getpid() {
		return nil, nil
	}
	n, err := strconv.Atoi(fdsText)
	names := strings.Split(namesText, ":")
	if err != nil || n < 1 || n > 8 {
		return nil, errors.New("socket activation: LISTEN_FDS is not 1..8")
	}
	var out []net.Listener
	fail := func(err error) ([]net.Listener, error) {
		for _, l := range out {
			l.Close()
		}
		return nil, err
	}
	for i := range n {
		fd := 3 + i
		syscall.CloseOnExec(fd)
		name := "fd" + strconv.Itoa(fd)
		if i < len(names) && names[i] != "" {
			name = names[i]
		}
		f := os.NewFile(uintptr(fd), name)
		ln, err := net.FileListener(f)
		f.Close()
		if err != nil {
			return fail(fmt.Errorf("socket activation: %s: %v", name, err))
		}
		if _, ok := ln.(*net.UnixListener); !ok {
			ln.Close()
			return fail(fmt.Errorf("socket activation: %s is not a Unix stream socket", name))
		}
		out = append(out, ln)
	}
	return out, nil
}

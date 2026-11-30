package vet

import (
	"log/slog"
	"net"
)

// peerListener accepts only connections whose peer uid (SO_PEERCRED) is allowed; any other is
// closed at once. The socket's file mode stays the first barrier.
type peerListener struct {
	net.Listener
	allowed map[int]bool
	log     *slog.Logger
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err == nil && l.allowed[uid] {
			return c, nil
		}
		if err != nil {
			l.log.Warn("socket peer refused: no credentials", "err", err)
		} else {
			l.log.Warn("socket peer refused", "uid", uid)
		}
		c.Close()
	}
}

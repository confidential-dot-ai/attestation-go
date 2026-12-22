package remote

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// socketPeerUID returns the effective uid of the process that listens on the
// other end of conn (getpeerucred).
func socketPeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetPeerUcred(fd)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	uid := cred.Geteuid()
	if uid < 0 {
		return 0, fmt.Errorf("getpeerucred returned no effective uid")
	}
	return uint32(uid), nil
}

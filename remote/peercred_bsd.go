//go:build darwin || freebsd

package remote

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// xucredVersion is XUCRED_VERSION, which x/sys does not export.
const xucredVersion = 0

// socketPeerUID returns the effective uid the kernel recorded for the process
// that listens on the other end of conn (LOCAL_PEERCRED).
func socketPeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	if cred.Version != xucredVersion {
		return 0, fmt.Errorf("LOCAL_PEERCRED returned xucred version %d, want %d", cred.Version, xucredVersion)
	}
	return cred.Uid, nil
}

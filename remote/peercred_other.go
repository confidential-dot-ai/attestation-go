//go:build !linux && !darwin && !freebsd && !solaris

package remote

import (
	"errors"
	"net"
)

// socketPeerUID fails closed where the package has no peer-credential call:
// without one, nothing ties the connection to the socket that was checked.
func socketPeerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("peer credentials cannot be read on this platform")
}

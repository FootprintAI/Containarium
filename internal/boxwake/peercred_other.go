//go:build !linux

package boxwake

import (
	"errors"
	"net"
)

const peerCredSupported = false

func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("socket peer credentials are not supported on this platform")
}

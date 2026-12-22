package boxwake

import (
	"context"
	"errors"
	"net"

	"google.golang.org/grpc/credentials"
)

// peerAuthInfo is the identity the kernel recorded when the caller connected.
type peerAuthInfo struct {
	credentials.CommonAuthInfo
	uid uint32
}

func (peerAuthInfo) AuthType() string { return "unix-peercred" }

// peerCreds reads the caller's uid from the socket. It exchanges no bytes, so
// a client dials with plain (insecure) credentials.
type peerCreds struct{}

func (peerCreds) ServerHandshake(c net.Conn) (net.Conn, credentials.AuthInfo, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, nil, errors.New("not a Unix socket connection")
	}
	uid, err := peerUID(uc)
	if err != nil {
		return nil, nil, err
	}
	return c, peerAuthInfo{
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.NoSecurity},
		uid:            uid,
	}, nil
}

func (peerCreds) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("peer credentials are server-side only")
}

func (peerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "unix-peercred"}
}

func (c peerCreds) Clone() credentials.TransportCredentials { return c }

func (peerCreds) OverrideServerName(string) error { return nil }

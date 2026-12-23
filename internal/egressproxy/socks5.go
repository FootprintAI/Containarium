package egressproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// SOCKS5Auth is the username and password (RFC 1929) a client must present.
type SOCKS5Auth struct {
	Username string
	Password string
}

// SessionUsername is the fixed username NewSessionAuth pairs with its random
// password. It is not a secret; the password is.
const SessionUsername = "containarium"

// NewSessionAuth returns credentials for one proxy session: the fixed
// SessionUsername and a fresh random 128-bit password, hex encoded.
func NewSessionAuth() (*SOCKS5Auth, error) {
	var pw [16]byte
	if _, err := rand.Read(pw[:]); err != nil {
		return nil, fmt.Errorf("generate SOCKS password: %w", err)
	}
	return &SOCKS5Auth{Username: SessionUsername, Password: hex.EncodeToString(pw[:])}, nil
}

// ServeSOCKS5Auth runs a minimal SOCKS5 CONNECT proxy on listenAddr until ctx
// is cancelled. It egresses from whatever host runs it — used by the operator
// side of "egress via client" (#808): the box's traffic, tunnelled to here,
// leaves with this machine's IP. Returns the bound address (useful when
// listenAddr used port 0).
//
// When auth is not nil the proxy refuses a client that does not present those
// credentials; both fields must then be set. The proxy is reached through an
// ssh -R listener on a host other tenants share, so without credentials any
// of them could use it to egress from the operator's machine. A nil auth
// serves anyone who can connect.
//
// Scope is intentionally small: CONNECT only, IPv4 + domain targets — enough
// for an HTTP(S) browser. It is meant to be bound to loopback.
func ServeSOCKS5Auth(ctx context.Context, listenAddr string, auth *SOCKS5Auth, logf func(string, ...any)) (string, error) {
	if auth != nil && (auth.Username == "" || auth.Password == "") {
		// Empty credentials would be matched by a client that sends none.
		return "", errors.New("socks5: auth needs a username and a password")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", fmt.Errorf("socks listen %s: %w", listenAddr, err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go socksHandle(c, auth)
		}
	}()
	logf("socks5 listening on %s", ln.Addr())
	return ln.Addr().String(), nil
}

func socksHandle(c net.Conn, auth *SOCKS5Auth) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	// Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if auth == nil {
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil { // no-auth
			return
		}
	} else {
		if !bytes.Contains(methods, []byte{0x02}) {
			_, _ = c.Write([]byte{0x05, 0xFF}) // no acceptable method
			return
		}
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if !socksCheckPassword(c, auth) {
			return
		}
	}

	// Request: VER, CMD, RSV, ATYP
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // CONNECT only
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		d := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, d); err != nil {
			return
		}
		host = string(d)
	default: // IPv6 unsupported
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)

	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 15*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // conn refused
		return
	}
	defer func() { _ = up.Close() }()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{}) // clear handshake deadline for the data phase

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

// socksCheckPassword runs the RFC 1929 sub-negotiation and reports whether the
// client presented the expected credentials.
func socksCheckPassword(c net.Conn, auth *SOCKS5Auth) bool {
	v := make([]byte, 2)
	if _, err := io.ReadFull(c, v[:1]); err != nil || v[0] != 0x01 {
		return false
	}
	read := func() ([]byte, bool) {
		if _, err := io.ReadFull(c, v[1:2]); err != nil {
			return nil, false
		}
		b := make([]byte, int(v[1]))
		if _, err := io.ReadFull(c, b); err != nil {
			return nil, false
		}
		return b, true
	}
	user, ok := read()
	if !ok {
		return false
	}
	pass, ok := read()
	if !ok {
		return false
	}
	okUser := subtle.ConstantTimeCompare(user, []byte(auth.Username))
	okPass := subtle.ConstantTimeCompare(pass, []byte(auth.Password))
	if okUser&okPass != 1 {
		_, _ = c.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := c.Write([]byte{0x01, 0x00})
	return err == nil
}

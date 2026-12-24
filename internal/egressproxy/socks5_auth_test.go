package egressproxy

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
)

func socksEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// dial runs the greeting offering the given methods and returns the reply.
func socksGreet(t *testing.T, addr string, methods ...byte) (net.Conn, []byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write(append([]byte{0x05, byte(len(methods))}, methods...)) //nolint:gosec // G115: test inputs are short fixed strings and a port
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("greeting reply: %v", err)
	}
	return c, rep
}

func socksLogin(c net.Conn, user, pass string) []byte {
	b := []byte{0x01, byte(len(user))} //nolint:gosec // G115: test inputs are short fixed strings and a port
	b = append(b, user...)
	b = append(b, byte(len(pass))) //nolint:gosec // G115: test inputs are short fixed strings and a port
	b = append(b, pass...)
	_, _ = c.Write(b)
	rep := make([]byte, 2)
	_, _ = io.ReadFull(c, rep)
	return rep
}

// socksConnect sends a CONNECT for target on c and reports whether the proxy
// answered with success. A closed connection or a failure reply is false.
func socksConnect(c net.Conn, target string) bool {
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := net.LookupPort("tcp", portStr)
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...) //nolint:gosec // G115: test inputs are short fixed strings and a port
	req = append(req, byte(port>>8), byte(port))                            //nolint:gosec // G115: test inputs are short fixed strings and a port
	_, _ = c.Write(req)
	resp := make([]byte, 10)
	if _, err := io.ReadFull(c, resp); err != nil {
		return false
	}
	return resp[1] == 0x00
}

func socksAuthServer(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	addr, err := ServeSOCKS5Auth(ctx, "127.0.0.1:0", &SOCKS5Auth{Username: "u", Password: "secret"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestSOCKS5Auth(t *testing.T) {
	addr := socksAuthServer(t)
	target := socksEcho(t)

	// A client that offers only no-auth is refused.
	if _, rep := socksGreet(t, addr, 0x00); rep[1] != 0xFF {
		t.Errorf("no-auth only: method = %#x, want 0xff", rep[1])
	}
	// Right credentials connect through to the target.
	c, rep := socksGreet(t, addr, 0x00, 0x02)
	if rep[1] != 0x02 {
		t.Fatalf("method = %#x, want 0x02", rep[1])
	}
	if r := socksLogin(c, "u", "secret"); r[0] != 0x01 || r[1] != 0x00 {
		t.Fatalf("right credentials refused: %v", r)
	}
	if !socksConnect(c, target) {
		t.Fatal("CONNECT after a good login was refused")
	}
	_, _ = c.Write([]byte("ping"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q err %v", got, err)
	}
}

// A client that does not present the right credentials must get no proxy:
// the login is answered with a failure and a CONNECT sent after it goes
// nowhere. Checking the login reply alone is not enough, because a server
// that reports the failure and then serves the CONNECT anyway would pass.
func TestSOCKS5AuthRefusesBadCredentials(t *testing.T) {
	addr := socksAuthServer(t)
	target := socksEcho(t)

	for _, tc := range []struct{ name, user, pass string }{
		{"wrong password", "u", "wrong"},
		{"wrong username", "x", "secret"},
		{"both wrong", "x", "wrong"},
		{"empty password", "u", ""},
		{"empty username", "", "secret"},
		{"both empty", "", ""},
		{"password with a suffix", "u", "secret1"},
		{"password prefix", "u", "secre"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rep := socksGreet(t, addr, 0x02)
			if rep[1] != 0x02 {
				t.Fatalf("method = %#x, want 0x02", rep[1])
			}
			if r := socksLogin(c, tc.user, tc.pass); r[0] != 0x01 || r[1] == 0x00 {
				t.Errorf("login reply = %v, want version 1 and a failure status", r)
			}
			if socksConnect(c, target) {
				t.Error("CONNECT succeeded after a refused login")
			}
		})
	}
}

// A client that is told to log in and sends its CONNECT instead gets no proxy.
func TestSOCKS5AuthRefusesConnectWithoutLogin(t *testing.T) {
	addr := socksAuthServer(t)
	c, rep := socksGreet(t, addr, 0x00, 0x02)
	if rep[1] != 0x02 {
		t.Fatalf("method = %#x, want 0x02", rep[1])
	}
	if socksConnect(c, socksEcho(t)) {
		t.Error("CONNECT succeeded without a login")
	}
}

// Credentials with an empty password would be matched by a client that sends
// an empty one, so the server refuses to start with them.
func TestServeSOCKS5AuthRefusesEmptyCredentials(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, a := range []*SOCKS5Auth{{}, {Username: "u"}, {Password: "secret"}} {
		if addr, err := ServeSOCKS5Auth(ctx, "127.0.0.1:0", a, nil); err == nil {
			t.Errorf("ServeSOCKS5Auth(%+v) listened on %s, want an error", *a, addr)
		}
	}
}

func TestNewSessionAuth(t *testing.T) {
	a, err := NewSessionAuth()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSessionAuth()
	if err != nil {
		t.Fatal(err)
	}
	if a.Username != SessionUsername || b.Username != SessionUsername {
		t.Errorf("usernames = %q, %q, want %q", a.Username, b.Username, SessionUsername)
	}
	// 16 random bytes, hex encoded.
	if raw, err := hex.DecodeString(a.Password); err != nil || len(raw) != 16 {
		t.Errorf("password %q is not 16 hex-encoded bytes (err %v)", a.Password, err)
	}
	if a.Password == b.Password {
		t.Error("two sessions got the same password")
	}
}

func TestSOCKS5NoAuthStillWorks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := ServeSOCKS5Auth(ctx, "127.0.0.1:0", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, rep := socksGreet(t, addr, 0x00); rep[1] != 0x00 {
		t.Errorf("method = %#x, want 0x00", rep[1])
	}
}

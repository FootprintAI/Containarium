package egressproxy

import (
	"context"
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

func TestSOCKS5Auth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := ServeSOCKS5Auth(ctx, "127.0.0.1:0", &SOCKS5Auth{Username: "u", Password: "secret"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// A client that offers only no-auth is refused.
	if _, rep := socksGreet(t, addr, 0x00); rep[1] != 0xFF {
		t.Errorf("no-auth only: method = %#x, want 0xff", rep[1])
	}
	// Wrong password is refused.
	c, rep := socksGreet(t, addr, 0x00, 0x02)
	if rep[1] != 0x02 {
		t.Fatalf("method = %#x, want 0x02", rep[1])
	}
	if r := socksLogin(c, "u", "wrong"); r[1] == 0x00 {
		t.Error("wrong password accepted")
	}
	// Right credentials connect through to the target.
	target := socksEcho(t)
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := net.LookupPort("tcp", portStr)
	c, _ = socksGreet(t, addr, 0x02)
	if r := socksLogin(c, "u", "secret"); r[1] != 0x00 {
		t.Fatalf("right credentials refused: %v", r)
	}
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...) //nolint:gosec // G115: test inputs are short fixed strings and a port
	req = append(req, byte(port>>8), byte(port))                            //nolint:gosec // G115: test inputs are short fixed strings and a port
	_, _ = c.Write(req)
	resp := make([]byte, 10)
	if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0x00 {
		t.Fatalf("connect reply %v err %v", resp, err)
	}
	_, _ = c.Write([]byte("ping"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q err %v", got, err)
	}
}

func TestSOCKS5NoAuthStillWorks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := ServeSOCKS5(ctx, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, rep := socksGreet(t, addr, 0x00); rep[1] != 0x00 {
		t.Errorf("method = %#x, want 0x00", rep[1])
	}
}

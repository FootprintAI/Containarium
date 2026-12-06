package egressproxy

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Socket-owner checks for the egress-via-client upstream (#3967). The daemon
// may only relay to a host-loopback listener the box account's own `ssh -R`
// opened; these tests pin that against a fake /proc (two boxes and a daemon on
// one host) and against the real kernel tables.

const (
	uidAlice  = 1001 // box A's host account
	uidBob    = 1002 // box B's host account
	uidDaemon = 0
)

// procNetTCPHeader is the kernel's header line; the parser must skip it.
const procNetTCPHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

// writeFakeProc lays out <root>/net/tcp and <root>/net/tcp6.
func writeFakeProc(t *testing.T, tcp, tcp6 string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(procNetTCPHeader+tcp), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "net", "tcp6"), []byte(procNetTCPHeader+tcp6), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

// Ports in the fake host: 40001 is box A's ssh -R (127.0.0.1), 40002 is box
// B's, 8080 is a daemon port on 0.0.0.0, 40004 has box A on 127.0.0.1 but a
// daemon socket on [::] sharing the port, 40005 is box A on 127.0.0.2 only.
const fakeTCP = `   0: 0100007F:9C41 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 11 1 0000000000000000 100 0 0 10 0
   1: 0100007F:9C42 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 12 1 0000000000000000 100 0 0 10 0
   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 13 1 0000000000000000 100 0 0 10 0
   3: 0100007F:9C44 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 14 1 0000000000000000 100 0 0 10 0
   4: 0200007F:9C45 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 15 1 0000000000000000 100 0 0 10 0
   5: 0100007F:9C41 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1001        0 16 1 0000000000000000 100 0 0 10 0
`

const fakeTCP6 = `   0: 00000000000000000000000000000000:9C44 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21 1 0000000000000000 100 0 0 10 0
`

func TestParseSocketRow(t *testing.T) {
	cases := []struct {
		name   string
		line   string
		v6     bool
		ok     bool
		local  string
		remote string
		state  uint8
		uid    uint32
		inode  uint64
	}{
		{
			name:   "v4 loopback listener",
			line:   "   0: 0100007F:9C41 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 11 1 0000000000000000 100 0 0 10 0",
			ok:     true,
			local:  "127.0.0.1:40001",
			remote: "0.0.0.0:0",
			state:  0x0A,
			uid:    1001,
			inode:  11,
		},
		{
			name:   "v4 established",
			line:   "   5: 0100007F:9C41 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1001        0 16 1 0000000000000000 100 0 0 10 0",
			ok:     true,
			local:  "127.0.0.1:40001",
			remote: "127.0.0.1:54321",
			state:  0x01,
			uid:    1001,
			inode:  16,
		},
		{
			name:   "v6 v4-mapped loopback",
			line:   "   0: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   104        0 1 1 0000000000000000 100 0 0 10 0",
			v6:     true,
			ok:     true,
			local:  "[::ffff:127.0.0.1]:8080",
			remote: "[::]:0",
			state:  0x0A,
			uid:    104,
			inode:  1,
		},
		{name: "header", line: procNetTCPHeader, ok: false},
		{name: "short", line: "0: 0100007F:9C41", ok: false},
		{name: "bad uid", line: "   0: 0100007F:9C41 00000000:0000 0A 00000000:00000000 00:00000000 00000000  xx 0 11", ok: false},
		{name: "bad addr", line: "   0: ZZ00007F:9C41 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001 0 11", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row, ok := parseSocketRow(tc.line, tc.v6)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (row %+v)", ok, tc.ok, row)
			}
			if !ok {
				return
			}
			if got := row.Local.String(); got != tc.local {
				t.Errorf("local = %s, want %s", got, tc.local)
			}
			if got := row.Remote.String(); got != tc.remote {
				t.Errorf("remote = %s, want %s", got, tc.remote)
			}
			if row.State != tc.state {
				t.Errorf("state = %#x, want %#x", row.State, tc.state)
			}
			if row.UID != tc.uid {
				t.Errorf("uid = %d, want %d", row.UID, tc.uid)
			}
			if row.Inode != tc.inode {
				t.Errorf("inode = %d, want %d", row.Inode, tc.inode)
			}
		})
	}
}

// TestVerifyListener_TwoBoxesAndDaemon is the acceptance table: box A may only
// name its own listener; box B's port, a free port, and a daemon port are all
// refused.
func TestVerifyListener_TwoBoxesAndDaemon(t *testing.T) {
	owner := LoopbackOwner{ProcRoot: writeFakeProc(t, fakeTCP, fakeTCP6)}
	cases := []struct {
		name   string
		port   uint16
		uid    uint32
		ok     bool
		inodes []uint64
	}{
		{name: "box A names its own ssh -R listener", port: 40001, uid: uidAlice, ok: true, inodes: []uint64{11}},
		{name: "box B names its own ssh -R listener", port: 40002, uid: uidBob, ok: true, inodes: []uint64{12}},
		{name: "box A names box B's listener", port: 40002, uid: uidAlice},
		{name: "box B names box A's listener", port: 40001, uid: uidBob},
		{name: "no listener on the port", port: 40003, uid: uidAlice},
		{name: "daemon port on 0.0.0.0", port: 8080, uid: uidAlice},
		{name: "own listener shares the port with a daemon [::] socket", port: 40004, uid: uidAlice},
		{name: "own listener on 127.0.0.2 is not what 127.0.0.1 reaches", port: 40005, uid: uidAlice},
		{name: "daemon uid naming its own port is still only that uid", port: 8080, uid: uidDaemon, ok: true, inodes: []uint64{13}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, err := owner.VerifyListener(tc.port, tc.uid)
			if !tc.ok {
				if !errors.Is(err, ErrNotOwnedListener) {
					t.Fatalf("VerifyListener(%d, %d) = %v, want ErrNotOwnedListener", tc.port, tc.uid, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifyListener(%d, %d) = %v, want nil", tc.port, tc.uid, err)
			}
			if l.Port != tc.port || l.UID != tc.uid || !slices.Equal(l.inodes, tc.inodes) {
				t.Fatalf("listener = %+v, want port %d uid %d inodes %v", l, tc.port, tc.uid, tc.inodes)
			}
		})
	}
}

// TestVerifyListener_MissingProcFailsClosed: no socket table means no proof of
// ownership, so the answer is a refusal, not a pass.
func TestVerifyListener_MissingProcFailsClosed(t *testing.T) {
	owner := LoopbackOwner{ProcRoot: filepath.Join(t.TempDir(), "absent")}
	if _, err := owner.VerifyListener(40001, uidAlice); err == nil {
		t.Fatal("VerifyListener with no socket table = nil, want an error")
	}
}

// TestVerifyUnchanged_ReplacedListener: once the checked listener is gone, a
// new socket on the same port (even the same uid's) is not the one that was
// checked, and is refused.
func TestVerifyUnchanged_ReplacedListener(t *testing.T) {
	before := LoopbackOwner{ProcRoot: writeFakeProc(t, fakeTCP, fakeTCP6)}
	l, err := before.VerifyListener(40001, uidAlice)
	if err != nil {
		t.Fatal(err)
	}
	if err := before.VerifyUnchanged(l); err != nil {
		t.Fatalf("unchanged listener refused: %v", err)
	}

	// Box A's listener (inode 11) closed; box B bound the same port.
	rebound := `   0: 0100007F:9C41 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 99 1 0000000000000000 100 0 0 10 0
`
	after := LoopbackOwner{ProcRoot: writeFakeProc(t, rebound, "")}
	if err := after.VerifyUnchanged(l); !errors.Is(err, ErrNotOwnedListener) {
		t.Fatalf("rebound by another uid = %v, want ErrNotOwnedListener", err)
	}
	sameUID := `   0: 0100007F:9C41 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 98 1 0000000000000000 100 0 0 10 0
`
	after = LoopbackOwner{ProcRoot: writeFakeProc(t, sameUID, "")}
	if err := after.VerifyUnchanged(l); !errors.Is(err, ErrNotOwnedListener) {
		t.Fatalf("rebound by the same uid = %v, want ErrNotOwnedListener", err)
	}
}

// requireProcNet skips when the host has no /proc/net/tcp (non-Linux).
func requireProcNet(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skipf("no /proc/net/tcp on this host: %v", err)
	}
}

// startEcho opens a real echo listener on addr owned by this process's uid,
// which is the stand-in for the caller's own `ssh -R` listener.
func startEcho(t *testing.T, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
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
	return ln
}

func listenerPort(t *testing.T, ln net.Listener) uint16 {
	t.Helper()
	ap, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return ap.Port()
}

func TestVerifyListener_RealKernelTable(t *testing.T) {
	requireProcNet(t)
	ln := startEcho(t, "127.0.0.1:0")
	port := listenerPort(t, ln)
	me := uint32(os.Getuid()) // #nosec G115 -- uid fits in uint32

	owner := LoopbackOwner{ProcRoot: "/proc"}
	l, err := owner.VerifyListener(port, me)
	if err != nil {
		t.Fatalf("own listener refused: %v", err)
	}
	if err := owner.VerifyUnchanged(l); err != nil {
		t.Fatalf("own listener reported changed: %v", err)
	}
	if _, err := owner.VerifyListener(port, me+1); !errors.Is(err, ErrNotOwnedListener) {
		t.Fatalf("listener checked against another uid = %v, want ErrNotOwnedListener", err)
	}
}

// relayEcho sends "hi" through the relay at addr and reports whether it came
// back.
func relayEcho(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte("hi"))
	buf := make([]byte, 2)
	_, err = io.ReadFull(c, buf)
	return err == nil && string(buf) == "hi"
}

// TestRelay_UpstreamVerifier: the relay forwards while the listener checked at
// start is still the one bound, and cuts connections once it has been
// replaced by another socket on the same port.
func TestRelay_UpstreamVerifier(t *testing.T) {
	requireProcNet(t)
	ln := startEcho(t, "127.0.0.1:0")
	upstream := ln.Addr().String()
	me := uint32(os.Getuid()) // #nosec G115 -- uid fits in uint32
	owner := LoopbackOwner{ProcRoot: "/proc"}
	l, err := owner.VerifyListener(listenerPort(t, ln), me)
	if err != nil {
		t.Fatal(err)
	}

	m := NewManager()
	addr, err := m.Start("box", "127.0.0.1:0", upstream, []string{"127.0.0.1/8"}, nil,
		WithUpstreamVerifier(func(net.Conn) error { return owner.VerifyUnchanged(l) }))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop("box")

	for i := 0; i < 20; i++ {
		if !relayEcho(t, addr) {
			t.Fatalf("attempt %d: own listener not forwarded", i)
		}
	}

	// The checked listener goes away and something else takes the port.
	_ = ln.Close()
	startEcho(t, upstream)
	if relayEcho(t, addr) {
		t.Fatal("replaced listener was forwarded, want the connection cut")
	}
}

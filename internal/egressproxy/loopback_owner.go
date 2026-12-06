package egressproxy

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Socket-owner checks for the egress-via-client upstream (#3967).
//
// StartEgressProxy relays a box to 127.0.0.1:<upstream_port> in the host's
// network namespace. On a host shared by several boxes that port must be the
// listener the caller's own `ssh -R` opened, not another box's tunnel or a
// daemon port. sshd creates a remote-forward listener in the session process
// that runs as the logged-in account, so the kernel records that account's uid
// on the socket; the kernel's socket tables (/proc/net/tcp{,6}) are the
// source of truth for who owns which port.

// ErrNotOwnedListener means the named loopback port has no listener owned by
// the expected account: nothing listens there, or someone else does. Both
// cases share one error so a caller cannot use the answer to map other
// accounts' ports.
var ErrNotOwnedListener = errors.New("no host-loopback listener on that port is owned by the box's account")

// tcpListen is the kernel's TCP_LISTEN state as /proc/net/tcp prints it.
const tcpListen uint8 = 0x0A

// LoopbackOwner answers who owns host-loopback TCP sockets by reading the
// kernel's socket tables under ProcRoot (normally "/proc"). It must see the
// same network namespace the relay dials from.
type LoopbackOwner struct {
	ProcRoot string
}

// socketRow is one row of /proc/net/tcp or /proc/net/tcp6.
type socketRow struct {
	Local  netip.AddrPort
	Remote netip.AddrPort
	State  uint8
	UID    uint32
	Inode  uint64
}

// Listener is a loopback port whose listening sockets VerifyListener found to
// belong to UID. It remembers those sockets so VerifyUnchanged can tell them
// from a later socket on the same port.
type Listener struct {
	Port   uint16
	UID    uint32
	inodes []uint64 // sorted
}

// VerifyListener reports whether every listening socket that a connection to
// 127.0.0.1:port could reach belongs to uid, and that at least one exists.
// It returns ErrNotOwnedListener otherwise; a socket table that cannot be
// read is an error too (fail closed).
func (o LoopbackOwner) VerifyListener(port uint16, uid uint32) (Listener, error) {
	rows, err := o.rows()
	if err != nil {
		return Listener{}, err
	}
	l := Listener{Port: port, UID: uid}
	for _, r := range rows {
		if r.State != tcpListen || r.Local.Port() != port || !reachableFromLoopbackV4(r.Local.Addr()) {
			continue
		}
		if r.UID != uid {
			return Listener{}, ErrNotOwnedListener
		}
		l.inodes = append(l.inodes, r.Inode)
	}
	if len(l.inodes) == 0 {
		return Listener{}, ErrNotOwnedListener
	}
	slices.Sort(l.inodes)
	return l, nil
}

// VerifyUnchanged reports whether port is still served by exactly the sockets
// VerifyListener found. The relay calls it after each upstream dial: a socket
// never comes back once closed, and while the checked one holds the port no
// other account can bind it, so a match after the dial means the connection
// went to the checked listener. A listener the box's session dropped, and
// whatever took the port since, is refused.
//
// The accepted socket's own row cannot be used instead: the kernel reports it
// as uid 0 until the listening process calls accept().
func (o LoopbackOwner) VerifyUnchanged(l Listener) error {
	// The kernel prints the table a chunk at a time with no lock across
	// chunks, so a read racing other sockets can skip a row. Read again a few
	// times before refusing.
	var err error
	for attempt := 0; attempt < listenerLookupAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(listenerLookupBackoff)
		}
		var now Listener
		now, err = o.VerifyListener(l.Port, l.UID)
		if err != nil && !errors.Is(err, ErrNotOwnedListener) {
			return err
		}
		if err == nil && slices.Equal(now.inodes, l.inodes) {
			return nil
		}
		err = ErrNotOwnedListener
	}
	return err
}

// listenerLookupAttempts and listenerLookupBackoff bound VerifyUnchanged's
// re-reads.
const (
	listenerLookupAttempts = 3
	listenerLookupBackoff  = 5 * time.Millisecond
)

// reachableFromLoopbackV4 reports whether a socket bound to a would accept a
// connection to 127.0.0.1. An IPv6 wildcard counts even though a v6-only
// socket would not, which can only refuse more, never less.
func reachableFromLoopbackV4(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsUnspecified() || a == netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

func unmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (o LoopbackOwner) rows() ([]socketRow, error) {
	root := o.ProcRoot
	if root == "" {
		root = "/proc"
	}
	var out []socketRow
	for _, t := range []struct {
		file string
		v6   bool
	}{{"tcp", false}, {"tcp6", true}} {
		path := filepath.Join(root, "net", t.file)
		f, err := os.Open(path) // #nosec G304 -- fixed kernel table under the configured proc root
		if err != nil {
			if t.v6 && errors.Is(err, os.ErrNotExist) {
				continue // a host without IPv6 has no tcp6 table
			}
			return nil, fmt.Errorf("read socket table: %w", err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if r, ok := parseSocketRow(sc.Text(), t.v6); ok {
				out = append(out, r)
			}
		}
		err = sc.Err()
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
	}
	return out, nil
}

// parseSocketRow parses one /proc/net/tcp{,6} row:
//
//	sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid ...
//	0: 0100007F:9C41 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001 ...
func parseSocketRow(line string, v6 bool) (socketRow, bool) {
	f := strings.Fields(line)
	if len(f) < 10 || !strings.HasSuffix(f[0], ":") {
		return socketRow{}, false
	}
	local, ok := parseHexAddrPort(f[1], v6)
	if !ok {
		return socketRow{}, false
	}
	remote, ok := parseHexAddrPort(f[2], v6)
	if !ok {
		return socketRow{}, false
	}
	st, err := strconv.ParseUint(f[3], 16, 8)
	if err != nil {
		return socketRow{}, false
	}
	uid, err := strconv.ParseUint(f[7], 10, 32)
	if err != nil {
		return socketRow{}, false
	}
	inode, err := strconv.ParseUint(f[9], 10, 64)
	if err != nil {
		return socketRow{}, false
	}
	return socketRow{Local: local, Remote: remote, State: uint8(st), UID: uint32(uid), Inode: inode}, true
}

// parseHexAddrPort decodes the kernel's "ADDR:PORT" hex form. The address is
// printed as 32-bit words in host byte order; the port in big-endian hex.
func parseHexAddrPort(s string, v6 bool) (netip.AddrPort, bool) {
	addrHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	want := 8
	if v6 {
		want = 32
	}
	if len(addrHex) != want {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil {
		return netip.AddrPort{}, false
	}
	b := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	addr, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, uint16(port)), true
}

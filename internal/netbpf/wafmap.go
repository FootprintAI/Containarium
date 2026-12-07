package netbpf

import (
	"encoding/binary"
	"time"
)

// The Go side of the in-host WAF steering maps (#4084); mirrors the waf_*
// structs and defines of experimental/ebpf-phaseA/netpolicy.bpf.c.

// WAFSteerMark is the skb mark bit of a frame diverted to the in-host WAF
// (NETPOLICY_MARK_WAF_STEER). The host's TPROXY rule and fwmark rule match it.
const WAFSteerMark uint32 = 0x20000000

// WAFHeartbeatStale is how old the WAF process's heartbeat may be before the
// program treats it as down (WAF_HEARTBEAT_STALE_NS).
const WAFHeartbeatStale = 5 * time.Second

const (
	wafFlagBlock      = 1
	wafFlagFailClosed = 2

	wafSteerKeySize = 8
	wafSteerValSize = 8
	wafSenderSize   = 16
)

// WAFSteerKey identifies a flagged destination. Port 0 is the address's entry
// for packets whose port cannot be read.
type WAFSteerKey struct {
	Addr [4]byte // network byte order
	Port uint16
}

// WAFSteerEntry flags one (box address, port) for inspection.
type WAFSteerEntry struct {
	Addr     [4]byte // network byte order
	Port     uint16
	TenantID uint32 // only this tenant's boxes are steered
	// Block: the tenant's effective mode is block, so traffic that dodges the
	// WAF is dropped.
	Block bool
	// FailClosed: new connections that cannot be steered are dropped.
	FailClosed bool
}

// Key is the entry's map key.
func (e WAFSteerEntry) Key() WAFSteerKey { return WAFSteerKey{Addr: e.Addr, Port: e.Port} }

// WAFSender says how a box's frames reach the host.
type WAFSender struct {
	BridgeIfindex int
	BridgeMAC     [6]byte
	// BoxMAC is the MAC the box is configured with.
	BoxMAC [6]byte
}

// WAFStats counts what the program did with traffic to flagged destinations.
type WAFStats struct {
	Steered  uint64 // new connections sent to the WAF
	Bypassed uint64 // new connections that went direct
	Dropped  uint64 // packets dropped
}

func wafSteerKeyBytes(k WAFSteerKey) []byte {
	b := make([]byte, wafSteerKeySize)
	copy(b[0:4], k.Addr[:])
	binary.NativeEndian.PutUint16(b[4:6], k.Port) // compared with the ntoh'd dport
	return b
}

func wafSteerValueBytes(e WAFSteerEntry) []byte {
	b := make([]byte, wafSteerValSize)
	binary.NativeEndian.PutUint32(b[0:4], e.TenantID)
	if e.Block {
		b[4] |= wafFlagBlock
	}
	if e.FailClosed {
		b[4] |= wafFlagFailClosed
	}
	return b
}

func wafSenderBytes(s WAFSender) []byte {
	b := make([]byte, wafSenderSize)
	binary.NativeEndian.PutUint32(b[0:4], uint32(s.BridgeIfindex)) // #nosec G115 -- ifindex is a small positive int
	copy(b[4:10], s.BridgeMAC[:])
	copy(b[10:16], s.BoxMAC[:])
	return b
}
